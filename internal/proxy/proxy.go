package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"charm.land/bubbletea/v2"
	"github.com/oklog/ulid/v2"

	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

// DefaultMaxBodyBytes caps buffered request/response bodies to protect against
// OOM from large downloads or uploads passing through the proxy.
const DefaultMaxBodyBytes = 10 << 20 // 10 MiB

var hopHeaders = []string{
	"Proxy-Connection",
	"Proxy-Authorization",
	"Proxy-Authenticate",
	"Connection",
	"Keep-Alive",
	"Transfer-Encoding",
	"TE",
	"Trailer",
	"Upgrade",
}

// InterceptResult is sent on the intercept channel to unblock a paused flow.
type InterceptResult struct {
	Action string // "forward" or "drop"
	Edited *msg.EditedRequest
}

// Proxy is an HTTP intercepting forward proxy.
type Proxy struct {
	store        store.Store
	program      atomic.Pointer[tea.Program]
	scope        scope.Service
	interceptSvc atomic.Pointer[interceptHolder] // swapped by the UI, read by every request
	transport    http.RoundTripper
	interceptCh  sync.Map // map[string]chan InterceptResult
	ca           *CACert
	maxBodyBytes int64
	stopCh       chan struct{}
	closeOnce    sync.Once
}

// interceptHolder lets an interface value be swapped atomically.
type interceptHolder struct{ svc intercept.Service }

func New(s store.Store, p *tea.Program, sc scope.Service, is intercept.Service) *Proxy {
	pxy := &Proxy{
		store: s,
		scope: sc,
		transport: &http.Transport{
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
			// Generous: slow endpoints and time-based payloads (sleep(30))
			// must not be cut off by the proxy.
			ResponseHeaderTimeout: 2 * time.Minute,
			DisableCompression:    true,
			ForceAttemptHTTP2:     false,
		},
		maxBodyBytes: DefaultMaxBodyBytes,
		stopCh:       make(chan struct{}),
	}
	if p != nil {
		pxy.program.Store(p)
	}
	pxy.SetInterceptService(is)
	return pxy
}

// Close releases idle upstream connections and unblocks any paused intercepted
// requests so graceful shutdown does not stall waiting on user input.
func (p *Proxy) Close() {
	p.closeOnce.Do(func() {
		close(p.stopCh)
		if tr, ok := p.transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	})
}

func (p *Proxy) SetCA(ca *CACert) {
	p.ca = ca
}

// SetInterceptService replaces the intercept rules. It is called from the UI
// goroutine while request goroutines are reading them, so the swap is atomic.
func (p *Proxy) SetInterceptService(svc intercept.Service) {
	p.interceptSvc.Store(&interceptHolder{svc: svc})
}

// shouldIntercept reports whether the current intercept rules pause flow.
func (p *Proxy) shouldIntercept(flow *model.Flow) bool {
	h := p.interceptSvc.Load()
	return h != nil && h.svc != nil && h.svc.Evaluate(flow)
}

func (p *Proxy) IsInterceptPending(id string) bool {
	_, ok := p.interceptCh.Load(id)
	return ok
}

// SetProgram sets the tea.Program for sending events to the TUI.
func (p *Proxy) SetProgram(program *tea.Program) {
	p.program.Store(program)
}

func (p *Proxy) bodyLimit() int64 {
	if p.maxBodyBytes > 0 {
		return p.maxBodyBytes
	}
	return DefaultMaxBodyBytes
}

// readBodyPrefix reads at most limit+1 bytes of r so the proxy never buffers an
// unbounded body. When the body is longer than limit, truncated is true and the
// rest is still unread in r: the caller records captured(head, ...) in the flow
// but forwards forwardBody(head, ...), so the peer still receives every byte.
func readBodyPrefix(r io.Reader, limit int64) (head []byte, truncated bool, err error) {
	if r == nil {
		return nil, false, nil
	}
	head, err = io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	return head, int64(len(head)) > limit, nil
}

// captured is the part of a body read by readBodyPrefix that is kept in the
// flow record: at most limit bytes.
func captured(head []byte, truncated bool, limit int64) []byte {
	if truncated {
		return head[:limit]
	}
	return head
}

// forwardBody is the full body to pass on: the bytes already read followed by
// the unread rest when the body was longer than the capture limit.
func forwardBody(head []byte, truncated bool, rest io.Reader) io.Reader {
	if truncated {
		return io.MultiReader(bytes.NewReader(head), rest)
	}
	return bytes.NewReader(head)
}

// waitForIntercept pauses a request until the UI forwards/drops it, the client
// disconnects, the proxy closes, or the 5-minute safety timer expires.
func (p *Proxy) waitForIntercept(ctx context.Context, flowID string) (InterceptResult, string) {
	ch := make(chan InterceptResult, 1)
	p.interceptCh.Store(flowID, ch)
	defer p.interceptCh.Delete(flowID)

	timer := time.NewTimer(5 * time.Minute)
	defer timer.Stop()

	select {
	case result := <-ch:
		return result, ""
	case <-ctx.Done():
		return InterceptResult{Action: "drop"}, "client disconnected"
	case <-p.stopCh:
		return InterceptResult{Action: "drop"}, "proxy shutting down"
	case <-timer.C:
		return InterceptResult{Action: "drop"}, "intercept timeout"
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	flowID := newULID()

	// The server closes r.Body after the handler returns. It stays open until
	// then because a body over the capture limit is streamed on from it.
	limit := p.bodyLimit()
	reqHead, reqTruncated, err := readBodyPrefix(r.Body, limit)
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusInternalServerError)
		return
	}

	reqMsg := &model.Message{
		Method:      r.Method,
		URL:         r.URL.String(),
		HTTPVersion: formatHTTPVersion(r.ProtoMajor, r.ProtoMinor),
		Headers:     cloneHeaders(r.Header),
		Body:        captured(reqHead, reqTruncated, limit),
	}

	flow := &model.Flow{
		ID:         flowID,
		StartTime:  start,
		ClientAddr: r.RemoteAddr,
		Scheme:     "http",
		Host:       r.Host,
		Request:    reqMsg,
		State:      model.FlowPending,
	}
	if p.scope != nil {
		u := &url.URL{Scheme: "http", Host: r.Host, Path: r.URL.Path}
		flow.ScopeStatus = p.scope.Status(u)
	}
	p.sendEvent(msg.FlowStarted{Flow: flow})

	// Check intercept.
	if p.shouldIntercept(flow) {
		flow.State = model.FlowIntercepted
		_ = p.store.SaveFlow(context.Background(), flow)
		p.sendEvent(msg.InterceptionRequired{FlowID: flow.ID})

		result, reason := p.waitForIntercept(r.Context(), flow.ID)
		if result.Action == "drop" {
			flow.State = model.FlowDropped
			if reason != "" {
				flow.Error = reason
			}
			p.finalizeFlow(flow, nil)
			if reason == "intercept timeout" {
				http.Error(w, "intercept timeout", http.StatusGatewayTimeout)
			} else {
				http.Error(w, "intercepted and dropped", http.StatusForbidden)
			}
			return
		}
		if edited := result.Edited; edited != nil {
			if edited.Method != "" {
				flow.Request.Method = edited.Method
				r.Method = edited.Method
			}
			if edited.URL != "" {
				flow.Request.URL = edited.URL
				if parsed, parseErr := url.Parse(edited.URL); parseErr == nil {
					r.URL = parsed
				}
			}
			if edited.Headers != nil {
				flow.Request.Headers = edited.Headers
				r.Header = http.Header(edited.Headers)
			}
			if edited.Body != nil {
				flow.Request.Body = edited.Body
				reqHead, reqTruncated = edited.Body, false
			}
		}
	}

	targetURL := r.URL
	if !targetURL.IsAbs() {
		targetURL = &url.URL{
			Scheme:   "http",
			Host:     r.Host,
			Path:     r.URL.Path,
			RawQuery: r.URL.RawQuery,
		}
	}

	// The body may have been edited while intercepted, so its length comes
	// from the bytes actually sent, not from the client's original request.
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), forwardBody(reqHead, reqTruncated, r.Body))
	if err != nil {
		flow.Error = err.Error()
		flow.State = model.FlowFailed
		p.finalizeFlow(flow, nil)
		http.Error(w, "failed to create upstream request", http.StatusInternalServerError)
		return
	}
	if reqTruncated {
		// Streamed on unchanged: keep the client's declared length (-1 = chunked).
		outReq.ContentLength = r.ContentLength
	}
	copyHeaders(outReq.Header, r.Header)
	removeHopHeaders(outReq.Header)
	outReq.RequestURI = ""

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		flow.Error = err.Error()
		flow.State = model.FlowFailed
		p.finalizeFlow(flow, nil)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respHead, respTruncated, err := readBodyPrefix(resp.Body, limit)
	if err != nil {
		flow.Error = err.Error()
		flow.State = model.FlowFailed
		p.finalizeFlow(flow, nil)
		http.Error(w, "failed to read response body", http.StatusInternalServerError)
		return
	}

	respMsg := &model.Message{
		StatusCode:  resp.StatusCode,
		HTTPVersion: formatHTTPVersion(resp.ProtoMajor, resp.ProtoMinor),
		Headers:     cloneHeaders(resp.Header),
		Body:        captured(respHead, respTruncated, limit),
	}

	flow.Response = respMsg
	flow.State = model.FlowCompleted
	flow.Duration = time.Since(start)
	p.finalizeFlow(flow, nil)

	outHeaders := w.Header()
	copyHeaders(outHeaders, resp.Header)
	removeHopHeaders(outHeaders)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, forwardBody(respHead, respTruncated, resp.Body))
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	flowID := newULID()

	host := r.Host
	if host == "" {
		host = r.URL.Host
	}

	flow := &model.Flow{
		ID:         flowID,
		StartTime:  start,
		ClientAddr: r.RemoteAddr,
		Scheme:     "https",
		Host:       host,
		State:      model.FlowPending,
	}
	u := &url.URL{Scheme: "https", Host: host}
	if p.scope != nil {
		flow.ScopeStatus = p.scope.Status(u)
	}
	p.sendEvent(msg.FlowStarted{Flow: flow})

	if p.ca != nil && (p.scope == nil || p.scope.Evaluate(u)) {
		p.mitmConnect(w, r, flow, host)
		return
	}

	destConn, err := net.DialTimeout("tcp", host, 10*time.Second)
	if err != nil {
		flow.Error = err.Error()
		flow.State = model.FlowFailed
		p.finalizeFlow(flow, nil)
		http.Error(w, "failed to connect to upstream", http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		destConn.Close()
		flow.Error = "hijacking not supported"
		flow.State = model.FlowFailed
		p.finalizeFlow(flow, nil)
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		destConn.Close()
		flow.Error = err.Error()
		flow.State = model.FlowFailed
		p.finalizeFlow(flow, nil)
		return
	}

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	// Bidirectional tunnel copy. When either direction finishes, signal half-close
	// (or close) on the destination so the opposite io.Copy does not hang forever.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(destConn, clientConn)
		closeWriteOrClose(destConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, destConn)
		closeWriteOrClose(clientConn)
	}()
	wg.Wait()

	clientConn.Close()
	destConn.Close()

	flow.State = model.FlowCompleted
	flow.Duration = time.Since(start)
	p.finalizeFlow(flow, nil)
}

func closeWriteOrClose(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// HandleInterceptCommand processes a forward/drop command from the TUI.
func (p *Proxy) HandleInterceptCommand(cmd msg.ForwardInterceptedFlow) {
	p.decide(cmd.FlowID, InterceptResult{Action: "forward", Edited: cmd.Edited})
}

func (p *Proxy) HandleInterceptCommandDrop(cmd msg.DropInterceptedFlow) {
	p.decide(cmd.FlowID, InterceptResult{Action: "drop"})
}

// decide delivers the decision for a paused flow. It is called on the UI
// goroutine, so it must never block: the channel holds one decision, the
// first one wins, and any later one for the same flow is discarded.
func (p *Proxy) decide(flowID string, r InterceptResult) {
	v, ok := p.interceptCh.Load(flowID)
	if !ok {
		return
	}
	select {
	case v.(chan InterceptResult) <- r:
	default:
	}
}

func (p *Proxy) finalizeFlow(flow *model.Flow, resp *model.Message) {
	if resp != nil {
		flow.Response = resp
	}
	if flow.State == "" {
		flow.State = model.FlowCompleted
	}
	if flow.Duration == 0 {
		flow.Duration = time.Since(flow.StartTime)
	}
	_ = p.store.SaveFlow(context.Background(), flow)
	p.sendEvent(msg.FlowCompleted{Flow: flow})
}

func (p *Proxy) sendEvent(e tea.Msg) {
	if prog := p.program.Load(); prog != nil {
		prog.Send(e)
	}
}

func newULID() string {
	now := time.Now()
	return ulid.MustNew(ulid.Timestamp(now), rand.Reader).String()
}

func cloneHeaders(h http.Header) map[string][]string {
	if h == nil {
		return nil
	}
	m := make(map[string][]string, len(h))
	for k, v := range h {
		m[k] = append([]string(nil), v...)
	}
	return m
}

func copyHeaders(dst, src http.Header) {
	for k, v := range src {
		dst[k] = append([]string(nil), v...)
	}
}

func removeHopHeaders(h http.Header) {
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

func formatHTTPVersion(major, minor int) string {
	if major == 1 {
		if minor == 0 {
			return "HTTP/1.0"
		}
		return "HTTP/1.1"
	}
	if major == 2 {
		return "HTTP/2"
	}
	return fmt.Sprintf("HTTP/%d.%d", major, minor)
}
