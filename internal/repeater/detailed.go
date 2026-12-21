package repeater

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/session"
)

// Timing is the latency breakdown of one send.
type Timing struct {
	DNS     time.Duration `json:"dns"`
	Connect time.Duration `json:"connect"`
	TLS     time.Duration `json:"tls"`
	TTFB    time.Duration `json:"ttfb"` // request written → first response byte
	Total   time.Duration `json:"total"`
	Reused  bool          `json:"reused"` // pooled connection, no DNS/connect/TLS
}

func (t Timing) String() string {
	if t.Reused {
		return fmt.Sprintf("reused conn · TTFB %s · total %s", round(t.TTFB), round(t.Total))
	}
	return fmt.Sprintf("DNS %s · connect %s · TLS %s · TTFB %s · total %s",
		round(t.DNS), round(t.Connect), round(t.TLS), round(t.TTFB), round(t.Total))
}

func round(d time.Duration) time.Duration {
	if d < time.Millisecond {
		return d.Round(time.Microsecond)
	}
	return d.Round(time.Millisecond)
}

// Result is a completed send.
type Result struct {
	Response *model.Message
	Timing   Timing
	Flow     *model.Flow // the recorded flow (Source repeater)
}

// Recorder receives every flow the Repeater sends (the engine saves it and
// publishes it so the Logger, Sitemap and passive scanner see it).
type Recorder func(*model.Flow)

// SetRecorder installs the flow recorder (nil disables recording).
func (s *HTTPService) SetRecorder(r Recorder) {
	if r == nil {
		s.recorder.Store(nil)
		return
	}
	s.recorder.Store(&r)
}

// SetSessionHandler applies session-handling rules to every send.
func (s *HTTPService) SetSessionHandler(h *session.Handler) { s.sessions.Store(h) }

func newID() string { return ulid.Make().String() }

func (s *HTTPService) record(f *model.Flow) {
	if r := s.recorder.Load(); r != nil {
		(*r)(f)
	}
}

// Send replays a request with edits, like Replay, and returns timing and the
// recorded flow. HTTP2 forces an h2-capable client. Scope is enforced unless
// override is set.
func (s *HTTPService) Send(ctx context.Context, parent *model.Flow, edits Edits, http2, override bool) (*Result, error) {
	method, urlStr, headers, body := resolve(parent, edits)
	if s.scope != nil && !override {
		if u, err := url.Parse(urlStr); err == nil && s.scope.Status(u) != model.ScopeInScope {
			return nil, ErrOutOfScope
		}
	}
	u, err := url.Parse(urlStr)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad URL %q", urlStr)
	}
	preq := &proxy.Request{Method: method, URL: u, Header: http.Header{}, Body: body}
	for k, v := range headers {
		preq.Header[k] = append([]string(nil), v...)
	}
	var sessionErr error
	if h := s.sessions.Load(); h != nil {
		sessionErr = h.Apply(ctx, preq)
	}

	trace, timing := newTrace()
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), preq.Method, preq.URL.String(), bytes.NewReader(preq.Body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	setHeaders(req, preq.Header)
	req.ContentLength = int64(len(preq.Body))
	if len(preq.Body) == 0 {
		req.Body = http.NoBody
	}

	start := time.Now()
	flow := &model.Flow{
		ID: newID(), StartTime: start, Scheme: u.Scheme, Host: u.Host, Source: model.SourceRepeater,
		Request: &model.Message{Method: preq.Method, URL: preq.URL.String(), HTTPVersion: "HTTP/1.1",
			Headers: cloneHeaders(preq.Header), Body: preq.Body},
		State: model.FlowPending, Protocol: model.ProtoHTTP1,
	}
	if parent != nil {
		flow.ParentFlowID = parent.ID
	}
	if s.scope != nil {
		flow.ScopeStatus = s.scope.Status(u)
	}
	resp, redirectNote, err := s.do(req, http2, edits.FollowRedirects, override)
	total := time.Since(start)
	var notes []string
	if sessionErr != nil {
		notes = append(notes, "session handling: "+sessionErr.Error())
	}
	if redirectNote != "" {
		notes = append(notes, redirectNote)
	}
	flow.Notes = strings.Join(notes, "\n")
	if err != nil {
		flow.State, flow.Error, flow.Duration = model.FlowFailed, err.Error(), total
		s.record(flow)
		return nil, fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()
	respBody, truncated, err := s.readBody(resp.Body)
	t := timing()
	t.Total = time.Since(start)
	if err != nil {
		err = fmt.Errorf("read response body: %w", err)
		flow.State, flow.Error, flow.Duration = model.FlowFailed, err.Error(), t.Total
		s.record(flow)
		return nil, err
	}
	if truncated {
		flow.AddTag(model.TagResponseTruncated)
	}
	msg := &model.Message{StatusCode: resp.StatusCode, HTTPVersion: formatHTTPVersion(resp.ProtoMajor, resp.ProtoMinor),
		Headers: cloneHeaders(resp.Header), Body: respBody}
	flow.Response, flow.State, flow.Duration = msg, model.FlowCompleted, t.Total
	if resp.ProtoMajor == 2 {
		flow.Protocol = model.ProtoHTTP2
		flow.Request.HTTPVersion = "HTTP/2"
	}
	s.record(flow)
	return &Result{Response: msg, Timing: t, Flow: flow}, nil
}

// newTrace returns a trace that measures the phases of one request, and a
// function reading what it measured so far. Its callbacks run on transport
// goroutines (HTTP/2 writes and reads on separate ones), so they are guarded.
func newTrace() (*httptrace.ClientTrace, func() Timing) {
	var (
		mu                                   sync.Mutex
		t                                    Timing
		dnsStart, connStart, tlsStart, wrote time.Time
	)
	locked := func(f func()) { mu.Lock(); f(); mu.Unlock() }
	trace := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { locked(func() { dnsStart = time.Now() }) },
		DNSDone:           func(httptrace.DNSDoneInfo) { locked(func() { t.DNS = time.Since(dnsStart) }) },
		ConnectStart:      func(string, string) { locked(func() { connStart = time.Now() }) },
		ConnectDone:       func(string, string, error) { locked(func() { t.Connect = time.Since(connStart) }) },
		TLSHandshakeStart: func() { locked(func() { tlsStart = time.Now() }) },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { locked(func() { t.TLS = time.Since(tlsStart) }) },
		GotConn:           func(i httptrace.GotConnInfo) { locked(func() { t.Reused = i.Reused }) },
		WroteRequest:      func(httptrace.WroteRequestInfo) { locked(func() { wrote = time.Now() }) },
		GotFirstResponseByte: func() {
			locked(func() {
				if !wrote.IsZero() {
					t.TTFB = time.Since(wrote)
				}
			})
		},
	}
	return trace, func() Timing {
		mu.Lock()
		defer mu.Unlock()
		return t
	}
}

func resolve(flow *model.Flow, e Edits) (string, string, map[string][]string, []byte) {
	method, urlStr, headers, body := e.Method, e.URL, e.Headers, e.Body
	if flow != nil && flow.Request != nil {
		if method == "" {
			method = flow.Request.Method
		}
		if urlStr == "" {
			urlStr = flow.Request.URL
		}
		if headers == nil {
			headers = flow.Request.Headers
		}
		if body == nil {
			body = flow.Request.Body
		}
	}
	return method, urlStr, headers, body
}

// RawTarget is where a raw request is sent.
type RawTarget struct {
	Host string // host:port
	TLS  bool
	SNI  string // defaults to the host name
}

// ErrRawTooLarge reports a raw request over the size cap.
var ErrRawTooLarge = errors.New("raw request exceeds 10 MiB")

// SendRaw writes raw exactly as given (header order, casing, spacing and
// malformed syntax are preserved) and reads one response. Use it when the
// request must not be normalised by net/http. Scope is enforced on Host
// unless override is set. The connection is not reused.
func (s *HTTPService) SendRaw(ctx context.Context, target RawTarget, raw []byte, parentID string, override bool) (*Result, error) {
	if len(raw) > 10<<20 {
		return nil, ErrRawTooLarge
	}
	host, _, err := net.SplitHostPort(target.Host)
	if err != nil {
		return nil, fmt.Errorf("target must be host:port: %w", err)
	}
	scheme := "http"
	if target.TLS {
		scheme = "https"
	}
	u := &url.URL{Scheme: scheme, Host: target.Host, Path: "/"}
	if s.scope != nil && !override && s.scope.Status(u) != model.ScopeInScope {
		return nil, ErrOutOfScope
	}
	start := time.Now()
	flow := &model.Flow{ID: newID(), StartTime: start, Scheme: scheme, Host: target.Host,
		Source: model.SourceRepeater, Protocol: model.ProtoHTTP1, Request: parseRawRequest(raw, scheme, target.Host),
		State: model.FlowCompleted, ParentFlowID: parentID}
	if s.scope != nil {
		flow.ScopeStatus = s.scope.Status(u)
	}
	msg, t, truncated, err := s.exchangeRaw(ctx, target, host, raw)
	t.Total = time.Since(start)
	flow.Duration = t.Total
	if err != nil {
		flow.State, flow.Error = model.FlowFailed, err.Error()
		s.record(flow)
		return nil, err
	}
	flow.Response = msg
	if truncated {
		flow.AddTag(model.TagResponseTruncated)
	}
	s.record(flow)
	return &Result{Response: msg, Timing: t, Flow: flow}, nil
}

// exchangeRaw writes raw on a new connection and reads one response.
func (s *HTTPService) exchangeRaw(ctx context.Context, target RawTarget, host string, raw []byte) (msg *model.Message, t Timing, truncated bool, err error) {
	trace, timing := newTrace()
	conn, err := s.dial(httptrace.WithClientTrace(ctx, trace), target.Host)
	t = timing()
	if err != nil {
		return nil, t, false, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	if target.TLS {
		sni := target.SNI
		if sni == "" {
			sni = host
		}
		tStart := time.Now()
		tc := tls.Client(conn, &tls.Config{ServerName: sni, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS10})
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, t, false, fmt.Errorf("tls: %w", err)
		}
		t.TLS = time.Since(tStart)
		conn = tc
	}
	if _, err := conn.Write(raw); err != nil {
		return nil, t, false, err
	}
	wrote := time.Now()
	var rawResp bytes.Buffer
	tee := io.TeeReader(conn, &limitedBuffer{buf: &rawResp, max: int(s.respLimit()) + 64<<10})
	br := bufio.NewReader(&firstByte{r: tee, onFirst: func() { t.TTFB = time.Since(wrote) }})
	method := http.MethodGet
	if i := bytes.IndexByte(raw, ' '); i > 0 {
		method = string(raw[:i])
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		return nil, t, false, fmt.Errorf("read response: %w", err)
	}
	defer resp.Body.Close()
	body, truncated, err := s.readBody(resp.Body)
	if err != nil && len(body) == 0 {
		return nil, t, false, fmt.Errorf("read response body: %w", err)
	}
	return &model.Message{StatusCode: resp.StatusCode, HTTPVersion: formatHTTPVersion(resp.ProtoMajor, resp.ProtoMinor),
		Headers: cloneHeaders(resp.Header), Body: body, Raw: rawResp.Bytes()}, t, truncated, nil
}

// parseRawRequest best-effort parses raw for display; Raw keeps the bytes.
func parseRawRequest(raw []byte, scheme, host string) *model.Message {
	m := &model.Message{Raw: append([]byte(nil), raw...)}
	if req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw))); err == nil {
		m.Method = req.Method
		m.HTTPVersion = req.Proto
		m.URL = scheme + "://" + host + req.URL.RequestURI()
		m.Headers = cloneHeaders(req.Header)
		if req.Host != "" {
			m.Headers["Host"] = []string{req.Host}
		}
		if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
			m.Body = append([]byte(nil), raw[i+4:]...)
		}
	} else {
		line, _, _ := bytes.Cut(raw, []byte("\n"))
		parts := strings.Fields(string(line))
		if len(parts) >= 2 {
			m.Method = parts[0]
			m.URL = scheme + "://" + host + parts[1]
		}
	}
	return m
}

type firstByte struct {
	r       io.Reader
	onFirst func()
	seen    bool
}

func (f *firstByte) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if n > 0 && !f.seen {
		f.seen = true
		f.onFirst()
	}
	return n, err
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		l.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// RawFromFlow renders a flow's request as editable raw HTTP/1.1 text,
// preferring the captured wire bytes.
func RawFromFlow(f *model.Flow) []byte {
	if f == nil || f.Request == nil {
		return nil
	}
	return f.Request.WireBytes(true)
}

// TargetFromURL derives a RawTarget from an absolute URL.
func TargetFromURL(raw string) (RawTarget, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return RawTarget{}, fmt.Errorf("bad URL %q", raw)
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return RawTarget{Host: net.JoinHostPort(u.Hostname(), port), TLS: u.Scheme == "https"}, nil
}
