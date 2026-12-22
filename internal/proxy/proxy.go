package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/TsaH0/ouroboros/internal/bus"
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

// responseDecision unblocks a held response.
type responseDecision struct {
	Action string
	Edited *msg.EditedResponse
}

// Options are the runtime-adjustable proxy settings (Proxy → Options tab).
type Options struct {
	// EnableHTTP2 offers h2 to MITM'd clients via ALPN.
	EnableHTTP2 bool
	// PassThrough lists host globs (e.g. "*.apple.com") that are tunnelled
	// without TLS interception, like Burp's SSL pass-through list.
	PassThrough []string
	// UpstreamProxy chains every upstream connection through an http://,
	// https:// or socks5:// proxy. "" connects directly.
	UpstreamProxy string
	// InsecureUpstream accepts any server certificate. Like ClientCerts it is
	// never saved: forgetting that it is on would be dangerous.
	InsecureUpstream bool `json:"-"`
	// ClientCerts are shown to the servers they are for; the first match wins.
	ClientCerts []ClientCert `json:"-"`
}

// Proxy is an HTTP(S)/HTTP2/WebSocket intercepting forward proxy. It knows
// nothing about any UI: it publishes typed events from internal/msg on the
// event bus and receives intercept decisions through method calls.
type Proxy struct {
	store         store.Store
	logf          func(format string, args ...any)
	bus           atomic.Pointer[bus.Bus]
	scope         scope.Service
	interceptSvc  atomic.Pointer[interceptHolder]
	respIntercept atomic.Pointer[respInterceptHolder]
	hooks         atomic.Pointer[Hooks]
	opts          atomic.Pointer[resolvedOptions]
	transport     http.RoundTripper // HTTP/1.1 upstream (also WebSocket upgrades)
	transportH2   http.RoundTripper // used when the client spoke h2; nil = transport
	interceptCh   sync.Map          // flow ID -> chan InterceptResult
	respCh        sync.Map          // flow ID -> chan responseDecision
	ca            *CACert
	maxBodyBytes  int64
	maxWSCapture  int
	invisiblePort string          // upstream port for invisible TLS clients
	auth          *[32]byte       // hash of the credentials clients must send; nil = none
	dialed        sync.Map        // local address of every open upstream connection
	closing       context.Context // ends when Close is called
	stop          context.CancelFunc
	closeOnce     sync.Once
}

type resolvedOptions struct {
	Options
	upstream *url.URL
	certs    []*loadedCert
}

// interceptHolder lets an interface value be swapped atomically.
type interceptHolder struct{ svc intercept.Service }
type respInterceptHolder struct{ svc intercept.ResponseService }

// New builds a proxy. b may be nil; events are then discarded.
func New(s store.Store, b *bus.Bus, sc scope.Service, is intercept.Service) *Proxy {
	pxy := &Proxy{
		store:         s,
		logf:          log.Printf,
		scope:         sc,
		maxBodyBytes:  DefaultMaxBodyBytes,
		maxWSCapture:  1 << 20,
		invisiblePort: "443",
	}
	pxy.closing, pxy.stop = context.WithCancel(context.Background())
	pxy.transport = pxy.Transport(pxy.newTransport(false))
	pxy.transportH2 = pxy.Transport(pxy.newTransport(true))
	if b != nil {
		pxy.bus.Store(b)
	}
	pxy.opts.Store(&resolvedOptions{Options: Options{EnableHTTP2: true}})
	pxy.SetInterceptService(is)
	pxy.SetHooks(nil)
	return pxy
}

func (p *Proxy) newTransport(h2 bool) *http.Transport {
	return &http.Transport{
		Proxy:               p.UpstreamFor,
		DialContext:         p.dial,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		// Generous: slow endpoints and time-based payloads (sleep(30))
		// must not be cut off by the proxy.
		ResponseHeaderTimeout: 2 * time.Minute,
		DisableCompression:    true,
		ForceAttemptHTTP2:     h2,
	}
}

// Close releases idle upstream connections, ends open WebSockets and tunnels,
// and unblocks any paused intercepted requests so graceful shutdown does not
// stall waiting on user input.
func (p *Proxy) Close() {
	p.closeOnce.Do(func() {
		p.stop()
		p.closeIdleUpstream()
	})
}

func (p *Proxy) closeIdleUpstream() {
	for _, rt := range []http.RoundTripper{p.transport, p.transportH2} {
		if tr, ok := rt.(interface{ CloseIdleConnections() }); ok {
			tr.CloseIdleConnections()
		}
	}
}

// SetInvisiblePort sets the upstream port of invisible TLS clients (default
// 443): their handshake names a host but no port. Call it before serving.
func (p *Proxy) SetInvisiblePort(port string) error {
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("invisible port must be 1-65535, got %q", port)
	}
	p.invisiblePort = port
	return nil
}

func (p *Proxy) SetCA(ca *CACert) {
	p.ca = ca
}

// SetLogf sets where non-fatal errors, such as a flow that could not be saved,
// are reported (default log.Printf). Call it before serving.
func (p *Proxy) SetLogf(logf func(format string, args ...any)) { p.logf = logf }

// SetInterceptService replaces the request intercept rules. It is called from
// the UI goroutine while request goroutines read them, so the swap is atomic.
func (p *Proxy) SetInterceptService(svc intercept.Service) {
	p.interceptSvc.Store(&interceptHolder{svc: svc})
}

// ResponseInterceptService returns the response intercept rules, or nil.
func (p *Proxy) ResponseInterceptService() intercept.ResponseService {
	if h := p.respIntercept.Load(); h != nil {
		return h.svc
	}
	return nil
}

// SetResponseInterceptService replaces the response intercept rules.
func (p *Proxy) SetResponseInterceptService(svc intercept.ResponseService) {
	p.respIntercept.Store(&respInterceptHolder{svc: svc})
}

// SetHooks installs the request/response hook pipeline.
func (p *Proxy) SetHooks(h *Hooks) {
	if h == nil {
		h = &Hooks{}
	}
	p.hooks.Store(h)
}

// SetOptions validates and applies runtime options.
func (p *Proxy) SetOptions(o Options) error {
	r := &resolvedOptions{Options: o}
	if strings.TrimSpace(o.UpstreamProxy) != "" {
		u, err := url.Parse(strings.TrimSpace(o.UpstreamProxy))
		if err != nil {
			return fmt.Errorf("upstream proxy: %w", err)
		}
		switch u.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return fmt.Errorf("upstream proxy scheme must be http, https or socks5, got %q", u.Scheme)
		}
		if u.Host == "" {
			return fmt.Errorf("upstream proxy %q has no host", o.UpstreamProxy)
		}
		r.upstream = u
	}
	for _, pat := range o.PassThrough {
		if _, err := path.Match(strings.ToLower(pat), "x"); err != nil {
			return fmt.Errorf("pass-through pattern %q: %w", pat, err)
		}
	}
	certs, err := loadClientCerts(o.ClientCerts)
	if err != nil {
		return err
	}
	r.certs = certs
	p.opts.Store(r)
	p.closeIdleUpstream()
	return nil
}

// Options returns the current runtime options.
func (p *Proxy) Options() Options { return p.opts.Load().Options }

// UpstreamFor returns the configured upstream proxy, or nil for a direct
// connection. It has the signature of http.Transport.Proxy, so every tool that
// sends requests can take the same route as the proxy.
func (p *Proxy) UpstreamFor(*http.Request) (*url.URL, error) {
	if o := p.opts.Load(); o != nil && o.upstream != nil {
		return o.upstream, nil
	}
	return nil, nil
}

// passThrough reports whether host (with or without port) is on the
// SSL pass-through list.
func (p *Proxy) passThrough(host string) bool {
	h := strings.ToLower(host)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	for _, pat := range p.opts.Load().PassThrough {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if pat == h {
			return true
		}
		if ok, _ := path.Match(pat, h); ok {
			return true
		}
	}
	return false
}

// shouldIntercept reports whether the current intercept rules pause flow.
func (p *Proxy) shouldIntercept(flow *model.Flow) bool {
	h := p.interceptSvc.Load()
	return h != nil && h.svc != nil && h.svc.Evaluate(flow)
}

func (p *Proxy) shouldInterceptResponse(flow *model.Flow) bool {
	h := p.respIntercept.Load()
	return h != nil && h.svc != nil && h.svc.EvaluateResponse(flow)
}

func (p *Proxy) IsInterceptPending(id string) bool {
	_, ok := p.interceptCh.Load(id)
	return ok
}

// IsResponseInterceptPending reports whether a response is held for id.
func (p *Proxy) IsResponseInterceptPending(id string) bool {
	_, ok := p.respCh.Load(id)
	return ok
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

// interceptTimeout bounds how long a paused message waits for a decision.
const interceptTimeout = 5 * time.Minute

// waitFor publishes event and pauses until a decision for id arrives, the
// context ends, the proxy closes, or interceptTimeout passes; in the last
// three cases it returns drop and the reason. The channel is registered before
// the event goes out, so even an immediate decision is received.
func waitFor[T any](ctx context.Context, p *Proxy, m *sync.Map, id string, drop T, event any) (T, string) {
	ch := make(chan T, 1)
	m.Store(id, ch)
	defer m.Delete(id)
	p.publish(event)

	timer := time.NewTimer(interceptTimeout)
	defer timer.Stop()

	select {
	case result := <-ch:
		return result, ""
	case <-ctx.Done():
		return drop, "client disconnected"
	case <-p.closing.Done():
		return drop, "proxy shutting down"
	case <-timer.C:
		return drop, "intercept timeout"
	}
}

// decideOn delivers a decision without blocking: the channel holds one, the
// first wins and later ones for the same flow are discarded. It runs on the
// UI goroutine, so it must never block.
func decideOn[T any](m *sync.Map, id string, v T) {
	ch, ok := m.Load(id)
	if !ok {
		return
	}
	select {
	case ch.(chan T) <- v:
	default:
	}
}

// HandleInterceptCommand processes a forward command from the UI.
func (p *Proxy) HandleInterceptCommand(cmd msg.ForwardInterceptedFlow) {
	decideOn(&p.interceptCh, cmd.FlowID, InterceptResult{Action: "forward", Edited: cmd.Edited})
}

func (p *Proxy) HandleInterceptCommandDrop(cmd msg.DropInterceptedFlow) {
	decideOn(&p.interceptCh, cmd.FlowID, InterceptResult{Action: "drop"})
}

// HandleResponseCommand releases a held response, optionally edited.
func (p *Proxy) HandleResponseCommand(cmd msg.ForwardInterceptedResponse) {
	decideOn(&p.respCh, cmd.FlowID, responseDecision{Action: "forward", Edited: cmd.Edited})
}

// HandleResponseCommandDrop drops a held response.
func (p *Proxy) HandleResponseCommandDrop(cmd msg.DropInterceptedResponse) {
	decideOn(&p.respCh, cmd.FlowID, responseDecision{Action: "drop"})
}

// dial opens an upstream connection and remembers its local address for as
// long as it is open, so that isOwn can recognise the proxy's own requests.
// Transports with a custom dialer only speak HTTP/2 when told to, which is
// what keeps p.transport on HTTP/1.1.
func (p *Proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	local := c.LocalAddr().String()
	p.dialed.Store(local, struct{}{})
	return &trackedConn{Conn: c, onClose: func() { p.dialed.Delete(local) }}, nil
}

// isOwn reports whether a client is the proxy itself, which happens when a
// request for the proxy's own address reaches it. Serving it would loop.
func (p *Proxy) isOwn(clientAddr string) bool {
	_, ok := p.dialed.Load(clientAddr)
	return ok
}

type trackedConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *trackedConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.isOwn(r.RemoteAddr) {
		http.Error(w, "this address is the proxy itself", http.StatusLoopDetected)
		return
	}
	if !p.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="ouroboros"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	host := r.URL.Host
	if host == "" {
		host = r.Host // invisible proxying: origin-form request with a Host header
	}
	scheme := "http"
	if r.URL.Scheme == "https" {
		scheme = "https"
	}
	in := &inbound{
		ctx: r.Context(), req: r, scheme: scheme, host: host,
		proto: model.ProtoHTTP1, clientAddr: r.RemoteAddr,
	}
	if r.ProtoMajor == 2 {
		in.proto = model.ProtoHTTP2
	}
	if isWebSocketUpgrade(r) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "websocket upgrade needs a hijackable connection", http.StatusInternalServerError)
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		p.relayWebSocket(in, conn, bufrw.Reader)
		return
	}
	p.exchange(in, writerSink{w: w})
}

// decrypts reports whether TLS to host (host:port) is intercepted rather than
// tunnelled.
func (p *Proxy) decrypts(host string) bool {
	return p.ca != nil && (p.scope == nil || p.scope.Evaluate(&url.URL{Scheme: "https", Host: host})) && !p.passThrough(host)
}

// startTunnelFlow announces a new TLS connection to host (host:port).
func (p *Proxy) startTunnelFlow(host, clientAddr string) *model.Flow {
	flow := &model.Flow{
		ID:         NewID(),
		StartTime:  time.Now(),
		ClientAddr: clientAddr,
		Scheme:     "https",
		Host:       host,
		State:      model.FlowPending,
		Source:     model.SourceProxy,
	}
	if p.scope != nil {
		flow.ScopeStatus = p.scope.Status(&url.URL{Scheme: "https", Host: host})
	}
	p.publish(msg.FlowStarted{Flow: flow.Snapshot()})
	return flow
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}

	flow := p.startTunnelFlow(host, r.RemoteAddr)
	if p.decrypts(host) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			p.failFlow(flow, "hijacking not supported")
			http.Error(w, "hijacking not supported", http.StatusInternalServerError)
			return
		}
		clientConn, bufrw, err := hijacker.Hijack()
		if err != nil {
			p.failFlow(flow, err.Error())
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		// Wrap so TLS reads any bytes the HTTP server already buffered.
		conn := &readBufferedConn{Conn: clientConn, br: bufrw.Reader}
		p.serveMITM(r.Context(), conn, host, r.RemoteAddr, flow)
		return
	}

	destConn, err := p.DialTunnel(r.Context(), host)
	if err != nil {
		p.failFlow(flow, err.Error())
		http.Error(w, "failed to connect to upstream", http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		destConn.Close()
		p.failFlow(flow, "hijacking not supported")
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, bufrw, err := hijacker.Hijack()
	if err != nil {
		destConn.Close()
		p.failFlow(flow, err.Error())
		return
	}

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if n := bufrw.Reader.Buffered(); n > 0 {
		buffered, _ := bufrw.Reader.Peek(n)
		_, _ = destConn.Write(buffered)
	}
	p.tunnel(flow, clientConn, destConn)
}

// tunnel copies bytes between client and dest until both are done or the proxy
// closes, then closes them and records flow.
func (p *Proxy) tunnel(flow *model.Flow, clientConn, destConn net.Conn) {
	stop := context.AfterFunc(p.closing, func() {
		clientConn.Close()
		destConn.Close()
	})
	defer stop()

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
	if p.passThrough(flow.Host) {
		flow.AddTag(model.TagPassThrough)
	}
	p.finalizeFlow(flow)
}

// failFlow records flow as failed with reason.
func (p *Proxy) failFlow(flow *model.Flow, reason string) {
	flow.Error = reason
	flow.State = model.FlowFailed
	p.finalizeFlow(flow)
}

func closeWriteOrClose(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// finalizeFlow stores a finished flow and announces it.
func (p *Proxy) finalizeFlow(flow *model.Flow) {
	if flow.State == "" {
		flow.State = model.FlowCompleted
	}
	if flow.Duration == 0 {
		flow.Duration = time.Since(flow.StartTime)
	}
	p.saveFlow(flow)
	p.publish(msg.FlowCompleted{Flow: flow.Snapshot()})
}

// saveFlow stores flow even if the client has gone away. Traffic must keep
// moving when the store fails, so the error is reported rather than returned.
// The store gets its own copy: a held flow still changes after it is saved.
func (p *Proxy) saveFlow(flow *model.Flow) {
	if err := p.store.SaveFlow(context.Background(), flow.Snapshot()); err != nil {
		p.logf("proxy: flow %s was not saved: %v", flow.ID, err)
	}
}

func (p *Proxy) publish(e any) {
	if b := p.bus.Load(); b != nil {
		b.Publish(e)
	}
}

// NewID returns a new flow or frame ID (a ULID). IDs sort in creation order,
// also within the same millisecond: listings rely on that.
func NewID() string { return ulid.Make().String() }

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
	// Headers named in Connection are hop-by-hop too (RFC 9110 §7.6.1).
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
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
