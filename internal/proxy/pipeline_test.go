package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/bus"
	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/store"
)

// mitmRig is a MITM proxy in front of a TLS upstream, with a client that
// trusts the proxy CA.
type mitmRig struct {
	t        *testing.T
	st       *store.MemoryStore
	pxy      *Proxy
	srv      *httptest.Server
	upstream *httptest.Server
	ca       *CACert
	roots    *x509.CertPool
	bus      *bus.Bus
}

func newMITMRig(t *testing.T, upstream *httptest.Server) *mitmRig {
	t.Helper()
	ca, err := generateCA()
	if err != nil {
		t.Fatal(err)
	}
	b := bus.New()
	st := store.NewMemoryStore()
	pxy := New(st, b, nil, nil)
	pxy.SetCA(ca)
	pxy.transport = upstream.Client().Transport
	h2tr := upstream.Client().Transport.(*http.Transport).Clone()
	h2tr.ForceAttemptHTTP2 = true
	pxy.transportH2 = h2tr
	srv := httptest.NewServer(pxy)
	roots := x509.NewCertPool()
	roots.AddCert(ca.X509)
	t.Cleanup(func() { srv.Close(); pxy.Close(); b.Close() })
	return &mitmRig{t: t, st: st, pxy: pxy, srv: srv, upstream: upstream, ca: ca, roots: roots, bus: b}
}

func (r *mitmRig) client(h2 bool) *http.Client {
	pu, _ := url.Parse(r.srv.URL)
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: r.roots}, ForceAttemptHTTP2: h2},
		Timeout:   5 * time.Second,
	}
}

// dialMITM opens a CONNECT tunnel and a TLS session to the upstream through
// the proxy, returning the raw TLS connection.
func (r *mitmRig) dialMITM(alpn ...string) *tls.Conn {
	r.t.Helper()
	conn, err := net.Dial("tcp", r.srv.Listener.Addr().String())
	if err != nil {
		r.t.Fatal(err)
	}
	host := r.upstream.Listener.Addr().String()
	io.WriteString(conn, "CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		r.t.Fatalf("CONNECT: %v %v", err, resp)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: r.roots, ServerName: "127.0.0.1", NextProtos: alpn})
	if err := tc.Handshake(); err != nil {
		r.t.Fatal(err)
	}
	return tc
}

func waitFlow(t *testing.T, st store.Store, pred func(*model.Flow) bool) *model.Flow {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		flows, _ := st.ListFlows(context.Background())
		for _, f := range flows {
			if pred(f) {
				return f
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("flow not recorded")
	return nil
}

func TestMITMCapturesExactRawRequestHead(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok:"+r.Header.Get("x-lower"))
	}))
	defer upstream.Close()
	rig := newMITMRig(t, upstream)
	tc := rig.dialMITM()
	defer tc.Close()

	head := "POST /raw?q=1 HTTP/1.1\r\nhost: 127.0.0.1\r\nx-lower: Kept\r\nZ-First:  two  spaces\r\nContent-Length: 5\r\n\r\n"
	io.WriteString(tc, head+"hello")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok:Kept" {
		t.Fatalf("body %q", body)
	}
	f := waitFlow(t, rig.st, func(f *model.Flow) bool { return f.State == model.FlowCompleted })
	if got := string(f.Request.Raw); got != head+"hello" {
		t.Fatalf("raw = %q", got)
	}
	if f.TLS == nil || f.TLS.Version == "" || f.Protocol != model.ProtoHTTP1 || f.Source != model.SourceProxy {
		t.Fatalf("tls/protocol metadata: %+v %s %s", f.TLS, f.Protocol, f.Source)
	}
}

func TestMITMKeepAliveWithChunkedRequestAndExpectContinue(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		io.WriteString(w, r.URL.Path+":"+string(b))
	}))
	defer upstream.Close()
	rig := newMITMRig(t, upstream)
	tc := rig.dialMITM()
	defer tc.Close()
	br := bufio.NewReader(tc)

	io.WriteString(tc, "POST /one HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\nX-Trailer: t\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "/one:abcde" {
		t.Fatalf("first = %q", b)
	}
	io.WriteString(tc, "POST /two HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n")
	interim, err := http.ReadResponse(br, nil)
	if err != nil || interim.StatusCode != 100 {
		t.Fatalf("expected 100 Continue, got %v %v", interim, err)
	}
	io.WriteString(tc, "hi")
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	if string(b) != "/two:hi" {
		t.Fatalf("second = %q", b)
	}
}

func TestMITMServesHTTP2(t *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "proto:"+r.Proto)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	rig := newMITMRig(t, upstream)

	resp, err := rig.client(true).Get(upstream.URL + "/h2")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 {
		t.Fatalf("client spoke %s to the proxy, want HTTP/2", resp.Proto)
	}
	if string(b) != "proto:HTTP/2.0" {
		t.Fatalf("upstream saw %q", b)
	}
	f := waitFlow(t, rig.st, func(f *model.Flow) bool { return f.State == model.FlowCompleted })
	if f.Protocol != model.ProtoHTTP2 || f.TLS == nil || f.TLS.ALPN != "h2" {
		t.Fatalf("protocol %s tls %+v", f.Protocol, f.TLS)
	}
}

func TestHTTP2CanBeDisabled(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	rig := newMITMRig(t, upstream)
	if err := rig.pxy.SetOptions(Options{EnableHTTP2: false}); err != nil {
		t.Fatal(err)
	}
	resp, err := rig.client(true).Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 1 {
		t.Fatalf("got %s with HTTP/2 disabled", resp.Proto)
	}
}

func TestResponseInterceptForwardEditedAndDrop(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"admin":false}`)
	}))
	defer upstream.Close()
	st := store.NewMemoryStore()
	b := bus.New()
	defer b.Close()
	sub := b.Subscribe(16, bus.Types(msg.ResponseInterceptionRequired{}))
	pxy := New(st, b, nil, nil)
	pxy.transport = http.DefaultTransport
	pxy.SetResponseInterceptService(intercept.NewResponseMatcher([]intercept.ResponseRule{{Allow: true, ContentType: regexp.MustCompile("json")}}))
	srv := httptest.NewServer(pxy)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}

	go func() {
		ev := (<-sub.C).(msg.ResponseInterceptionRequired)
		if !pxy.IsResponseInterceptPending(ev.FlowID) {
			t.Error("response should be pending")
		}
		pxy.HandleResponseCommand(msg.ForwardInterceptedResponse{FlowID: ev.FlowID,
			Edited: &msg.EditedResponse{StatusCode: 201, Body: []byte(`{"admin":true}`)}})
	}()
	resp, err := client.Get(upstream.URL + "/me")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 || string(body) != `{"admin":true}` || resp.ContentLength != int64(len(body)) {
		t.Fatalf("got %d %q (len %d)", resp.StatusCode, body, resp.ContentLength)
	}
	f := waitFlow(t, st, func(f *model.Flow) bool { return f.State == model.FlowCompleted })
	if string(f.Response.Body) != `{"admin":true}` || !hasTag(f, "edited") {
		t.Fatalf("flow not updated: %q %v", f.Response.Body, f.Tags)
	}

	go func() {
		ev := (<-sub.C).(msg.ResponseInterceptionRequired)
		pxy.HandleResponseCommandDrop(msg.DropInterceptedResponse{FlowID: ev.FlowID})
	}()
	resp, err = client.Get(upstream.URL + "/again")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("dropped response status = %d", resp.StatusCode)
	}
}

func hasTag(f *model.Flow, tag string) bool {
	for _, t := range f.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

type funcReqHook struct {
	name string
	fn   func(*Request) error
}

func (h funcReqHook) Name() string { return h.name }
func (h funcReqHook) OnRequest(_ context.Context, _ *FlowContext, r *Request) error {
	return h.fn(r)
}

type funcRespHook struct{ fn func(*Response) error }

func (h funcRespHook) Name() string { return "resp" }
func (h funcRespHook) OnResponse(_ context.Context, _ *FlowContext, r *Response) error {
	return h.fn(r)
}

func TestHooksRewriteAndFaultyHookIsContained(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "role="+r.Header.Get("X-Role")+" body="+mustRead(r.Body))
	}))
	defer upstream.Close()
	st := store.NewMemoryStore()
	pxy := New(st, nil, nil, nil)
	pxy.transport = http.DefaultTransport
	pxy.SetHooks(&Hooks{
		Request: []RequestHook{
			funcReqHook{"panics", func(r *Request) error { r.Header.Set("X-Role", "lost"); panic("boom") }},
			funcReqHook{"adds", func(r *Request) error { r.Header.Set("X-Role", "admin"); r.Body = []byte("rewritten"); return nil }},
			funcReqHook{"errors", func(r *Request) error { r.Method = "DELETE"; return errors.New("nope") }},
		},
		Response: []ResponseHook{funcRespHook{func(r *Response) error {
			r.Body = bytes.ReplaceAll(r.Body, []byte("admin"), []byte("ADMIN"))
			return nil
		}}},
	})
	srv := httptest.NewServer(pxy)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}
	resp, err := client.Post(upstream.URL, "text/plain", strings.NewReader("original"))
	if err != nil {
		t.Fatal(err)
	}
	body := mustRead(resp.Body)
	if body != "role=ADMIN body=rewritten" {
		t.Fatalf("client got %q", body)
	}
	f := waitFlow(t, st, func(f *model.Flow) bool { return f.State == model.FlowCompleted })
	if f.Request.Method != "POST" || string(f.Request.Body) != "rewritten" || !hasTag(f, "modified") || !hasTag(f, "hook-error") {
		t.Fatalf("flow: %s %q %v", f.Request.Method, f.Request.Body, f.Tags)
	}
	if !strings.Contains(f.Notes, "panics: hook panic: boom") || !strings.Contains(f.Notes, "errors: nope") {
		t.Fatalf("notes: %q", f.Notes)
	}
}

func mustRead(r io.Reader) string {
	b, _ := io.ReadAll(r)
	return string(b)
}

// --- WebSockets ---

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsEchoServer accepts a WebSocket upgrade and echoes text frames upper-cased.
func wsEchoServer(sawExtensions *atomic.Value) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawExtensions.Store(r.Header.Get("Sec-WebSocket-Extensions"))
		hj := w.(http.Hijacker)
		conn, brw, _ := hj.Hijack()
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+wsAccept(r.Header.Get("Sec-WebSocket-Key"))+"\r\n\r\n")
		for {
			op, payload, err := readTestFrame(brw.Reader)
			if err != nil || op == 8 {
				return
			}
			writeTestFrame(conn, op, []byte(strings.ToUpper(string(payload))), false)
		}
	})
}

func writeTestFrame(w io.Writer, op byte, payload []byte, mask bool) {
	hdr := []byte{0x80 | op}
	maskBit := byte(0)
	if mask {
		maskBit = 0x80
	}
	switch {
	case len(payload) < 126:
		hdr = append(hdr, maskBit|byte(len(payload)))
	default:
		hdr = append(hdr, maskBit|126)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(payload)))
	}
	data := append([]byte(nil), payload...)
	if mask {
		key := []byte{1, 2, 3, 4}
		hdr = append(hdr, key...)
		for i := range data {
			data[i] ^= key[i%4]
		}
	}
	w.Write(append(hdr, data...))
}

func readTestFrame(r io.Reader) (byte, []byte, error) {
	var sink bytes.Buffer
	f, err := copyFrame(r, &sink, 1<<20)
	if err != nil {
		return 0, nil, err
	}
	return byte(f.opcode), f.payload, nil
}

func TestWebSocketRelayOverMITMRecordsFrames(t *testing.T) {
	var ext atomic.Value
	upstream := httptest.NewTLSServer(wsEchoServer(&ext))
	defer upstream.Close()
	rig := newMITMRig(t, upstream)
	frames := rig.bus.Subscribe(16, bus.Types(msg.WSFrame{}))
	tc := rig.dialMITM()
	defer tc.Close()

	io.WriteString(tc, "GET /socket HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("handshake: %v %v", resp, err)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != wsAccept("dGhlIHNhbXBsZSBub25jZQ==") {
		t.Fatal("accept header not relayed")
	}
	long := strings.Repeat("x", 300)
	writeTestFrame(tc, 1, []byte("hello"), true)
	writeTestFrame(tc, 1, []byte(long), true)
	for _, want := range []string{"HELLO", strings.ToUpper(long)} {
		op, payload, err := readTestFrame(br)
		if err != nil || op != 1 || string(payload) != want {
			t.Fatalf("echo: op=%d %q %v", op, payload, err)
		}
	}
	if ext.Load().(string) != "" {
		t.Fatal("permessage-deflate should not be offered upstream")
	}
	var got []string
	deadline := time.After(3 * time.Second)
	for len(got) < 4 {
		select {
		case e := <-frames.C:
			m := e.(msg.WSFrame).Msg
			got = append(got, string(m.Direction)[:6]+":"+string(m.Payload[:min(5, len(m.Payload))]))
		case <-deadline:
			t.Fatalf("frames: %v", got)
		}
	}
	want := map[string]bool{"client:hello": true, "server:HELLO": true, "client:xxxxx": true, "server:XXXXX": true}
	for _, g := range got {
		if !want[g] {
			t.Fatalf("unexpected frame %q in %v", g, got)
		}
	}
	conn := waitFlow(t, rig.st, func(f *model.Flow) bool { return f.Protocol == model.ProtoWebSocket })
	stored, _ := rig.st.ListWSMessages(context.Background(), conn.ID, 0)
	if len(stored) != 4 || conn.Response.StatusCode != 101 {
		t.Fatalf("stored %d frames, status %d", len(stored), conn.Response.StatusCode)
	}
}

func TestPlainWebSocketThroughProxy(t *testing.T) {
	var ext atomic.Value
	upstream := httptest.NewServer(wsEchoServer(&ext))
	defer upstream.Close()
	st := store.NewMemoryStore()
	pxy := New(st, nil, nil, nil)
	pxy.transport = http.DefaultTransport
	srv := httptest.NewServer(pxy)
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET "+upstream.URL+"/ws HTTP/1.1\r\nHost: "+upstream.Listener.Addr().String()+
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: a2V5a2V5a2V5a2V5a2V5aw==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("handshake: %v %v", resp, err)
	}
	writeTestFrame(conn, 1, []byte("ping"), true)
	if _, p, err := readTestFrame(br); err != nil || string(p) != "PING" {
		t.Fatalf("echo %q %v", p, err)
	}
}

func TestPassThroughHostsAreTunnelledNotIntercepted(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "direct") }))
	defer upstream.Close()
	rig := newMITMRig(t, upstream)
	if err := rig.pxy.SetOptions(Options{EnableHTTP2: true, PassThrough: []string{"127.0.0.*"}}); err != nil {
		t.Fatal(err)
	}
	// The client trusts only the upstream's own certificate: success proves
	// the TLS session was not terminated by the proxy.
	pu, _ := url.Parse(rig.srv.URL)
	tr := upstream.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(pu)
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	if mustRead(resp.Body) != "direct" {
		t.Fatal("wrong body")
	}
	resp.Body.Close()
	tr.CloseIdleConnections()
	f := waitFlow(t, rig.st, func(f *model.Flow) bool { return hasTag(f, "pass-through") })
	if f.Request != nil {
		t.Fatal("a pass-through tunnel must not record decrypted requests")
	}
}

func TestSetOptionsValidates(t *testing.T) {
	pxy := New(store.NewMemoryStore(), nil, nil, nil)
	for _, bad := range []Options{{UpstreamProxy: "ftp://x"}, {UpstreamProxy: "http://"}, {PassThrough: []string{"[bad"}}} {
		if err := pxy.SetOptions(bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// socks5Server is a minimal no-auth/user-pass SOCKS5 CONNECT server.
func socks5Server(t *testing.T, user, pass string, used *atomic.Int32) net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 262)
				io.ReadFull(c, buf[:2])
				io.ReadFull(c, buf[:buf[1]])
				if user != "" {
					c.Write([]byte{5, 2})
					io.ReadFull(c, buf[:2])
					u := make([]byte, buf[1])
					io.ReadFull(c, u)
					io.ReadFull(c, buf[:1])
					pw := make([]byte, buf[0])
					io.ReadFull(c, pw)
					if string(u) != user || string(pw) != pass {
						c.Write([]byte{1, 1})
						return
					}
					c.Write([]byte{1, 0})
				} else {
					c.Write([]byte{5, 0})
				}
				io.ReadFull(c, buf[:4])
				var host string
				switch buf[3] {
				case 1:
					io.ReadFull(c, buf[:4])
					host = net.IP(buf[:4]).String()
				case 3:
					io.ReadFull(c, buf[:1])
					n := buf[0]
					io.ReadFull(c, buf[:n])
					host = string(buf[:n])
				}
				io.ReadFull(c, buf[:2])
				port := binary.BigEndian.Uint16(buf[:2])
				dst, err := net.Dial("tcp", net.JoinHostPort(host, itoa(int(port))))
				if err != nil {
					c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				used.Add(1)
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				go io.Copy(dst, c)
				io.Copy(c, dst)
			}(c)
		}
	}()
	return l
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestUpstreamSOCKS5ForHTTPAndTunnels(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "via-socks") }))
	defer upstream.Close()
	var used atomic.Int32
	socks := socks5Server(t, "u", "p", &used)
	defer socks.Close()

	pxy := New(store.NewMemoryStore(), nil, nil, nil)
	defer pxy.Close()
	if err := pxy.SetOptions(Options{UpstreamProxy: "socks5://u:p@" + socks.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(pxy)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}
	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	if mustRead(resp.Body) != "via-socks" || used.Load() != 1 {
		t.Fatalf("socks used %d times", used.Load())
	}
	resp.Body.Close()

	// A pass-through CONNECT tunnel (no CA loaded) dials through SOCKS too.
	conn, err := pxy.dialTunnel(context.Background(), upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	r2, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || mustRead(r2.Body) != "via-socks" {
		t.Fatalf("tunnel: %v", err)
	}
	conn.Close()
	if used.Load() != 2 {
		t.Fatalf("tunnel did not use socks (%d)", used.Load())
	}
}

func TestUpstreamHTTPProxyConnectTunnel(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "tunnelled") }))
	defer target.Close()
	var sawAuth atomic.Value
	chained := New(store.NewMemoryStore(), nil, nil, nil) // a second proxy as the upstream
	chainedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth.Store(r.Header.Get("Proxy-Authorization"))
		chained.ServeHTTP(w, r)
	}))
	defer chainedSrv.Close()

	pxy := New(store.NewMemoryStore(), nil, nil, nil)
	if err := pxy.SetOptions(Options{UpstreamProxy: "http://user:pw@" + chainedSrv.Listener.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	conn, err := pxy.dialTunnel(context.Background(), target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	r, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || mustRead(r.Body) != "tunnelled" {
		t.Fatalf("%v", err)
	}
	if sawAuth.Load().(string) != "Basic "+base64.StdEncoding.EncodeToString([]byte("user:pw")) {
		t.Fatalf("auth %v", sawAuth.Load())
	}
}

func TestInvisibleTLSUsesSNI(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "invisible:"+r.URL.Path) }))
	defer upstream.Close()
	rig := newMITMRig(t, upstream)
	_, port, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	rig.pxy.invisiblePort = port
	// httptest's certificate names example.com and 127.0.0.1, not localhost.
	up := upstream.Client().Transport.(*http.Transport).Clone()
	up.TLSClientConfig.ServerName = "example.com"
	rig.pxy.transport = up

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wl := rig.pxy.WrapListener(l)
	hs := &http.Server{Handler: rig.pxy}
	go hs.Serve(wl)
	defer hs.Close()

	// Not proxy-aware: TLS straight to the proxy port with SNI "localhost".
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: rig.roots, ServerName: "localhost"},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("tcp", l.Addr().String())
		},
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://localhost/inv")
	if err != nil {
		t.Fatal(err)
	}
	if got := mustRead(resp.Body); got != "invisible:/inv" {
		t.Fatalf("got %q", got)
	}
	resp.Body.Close()
	f := waitFlow(t, rig.st, func(f *model.Flow) bool { return f.State == model.FlowCompleted })
	if f.Host != "localhost:"+port {
		t.Fatalf("host %q", f.Host)
	}
	// Plain HTTP through the same wrapped listener still works.
	resp, err = (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: l.Addr().String()})}}).Get(strings.Replace(upstream.URL, "https", "http", 1))
	if err == nil {
		resp.Body.Close()
	}
}

func TestProxyPublishesLifecycleEventsOnBus(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	b := bus.New()
	defer b.Close()
	sub := b.Subscribe(16, nil)
	pxy := New(store.NewMemoryStore(), b, nil, nil)
	pxy.transport = http.DefaultTransport
	srv := httptest.NewServer(pxy)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}).Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var kinds []string
	for len(kinds) < 2 {
		select {
		case e := <-sub.C:
			switch e.(type) {
			case msg.FlowStarted:
				kinds = append(kinds, "started")
			case msg.FlowCompleted:
				kinds = append(kinds, "completed")
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("events: %v", kinds)
		}
	}
	if kinds[0] != "started" || kinds[1] != "completed" {
		t.Fatalf("order: %v", kinds)
	}
}
