package repeater

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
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
	return s.send(ctx, parent, edits, sendOptions{http2: http2, allowed: s.scopeCheck(override),
		source: model.SourceRepeater, limit: s.respLimit(), record: s.record})
}

// Probe sends a request for a tool that sends many: the flow is returned but
// not recorded, and at most limit bytes of the response are read. allowed
// decides about the request and every redirect; there is no override.
func (s *HTTPService) Probe(ctx context.Context, edits Edits, source model.Source, http2 bool, limit int64, allowed func(*url.URL) bool) (*Result, error) {
	return s.send(ctx, nil, edits, sendOptions{http2: http2, allowed: allowed, source: source, limit: limit, record: func(*model.Flow) {}})
}

type sendOptions struct {
	http2   bool
	allowed func(*url.URL) bool // checked for the request and every redirect
	source  model.Source
	limit   int64 // response bytes read
	record  func(*model.Flow)
}

func (s *HTTPService) send(ctx context.Context, parent *model.Flow, edits Edits, o sendOptions) (*Result, error) {
	method, urlStr, headers, body := resolve(parent, edits)
	u, err := url.Parse(urlStr)
	if err == nil && !o.allowed(u) {
		return nil, ErrOutOfScope
	}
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
		ID: newID(), StartTime: start, Scheme: u.Scheme, Host: u.Host, Source: o.source,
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
	resp, redirectNote, err := s.do(req, o.http2, edits.FollowRedirects, o.allowed)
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
		o.record(flow)
		return nil, fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()
	respBody, truncated, err := readBody(resp.Body, o.limit)
	t := timing()
	t.Total = time.Since(start)
	if err != nil {
		err = fmt.Errorf("read response body: %w", err)
		flow.State, flow.Error, flow.Duration = model.FlowFailed, err.Error(), t.Total
		o.record(flow)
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
	o.record(flow)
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
