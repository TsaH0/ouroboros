package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/store"
)

func plainRig(t *testing.T) (*Proxy, store.Store, *http.Client) {
	t.Helper()
	st := store.NewMemoryStore()
	p := New(st, nil, nil, nil)
	srv := httptest.NewServer(p)
	t.Cleanup(func() { p.Close(); srv.Close() })
	u, _ := url.Parse(srv.URL)
	return p, st, &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableCompression: true}}
}

// Server-sent events were buffered until the stream ended, so a page using
// EventSource got nothing at all.
func TestEventStreamReachesTheClientWhileOpen(t *testing.T) {
	release := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "data: two\n\n")
	})
	check := func(t *testing.T, st store.Store, resp *http.Response, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		if line, err := br.ReadString('\n'); err != nil || line != "data: one\n" {
			t.Fatalf("first event = %q, %v", line, err)
		}
		release <- struct{}{}
		if rest, err := io.ReadAll(br); err != nil || !strings.Contains(string(rest), "data: two") {
			t.Fatalf("rest = %q, %v", rest, err)
		}
		f := waitFlow(t, st, func(f *model.Flow) bool { return f.State == model.FlowCompleted && f.Response != nil })
		if got := string(f.Response.Body); got != "data: one\n\ndata: two\n\n" {
			t.Fatalf("recorded body = %q", got)
		}
	}
	t.Run("plain", func(t *testing.T) {
		up := httptest.NewServer(h)
		defer up.Close()
		_, st, c := plainRig(t)
		c.Timeout = 3 * time.Second
		resp, err := c.Get(up.URL)
		check(t, st, resp, err)
	})
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("mitm h2=%v", h2), func(t *testing.T) {
			up := httptest.NewTLSServer(h)
			defer up.Close()
			r := newMITMRig(t, up)
			c := r.client(h2)
			c.Timeout = 3 * time.Second
			resp, err := c.Get(up.URL)
			check(t, r.st, resp, err)
		})
	}
}

// A browser pointed at the proxy's own address made it proxy to itself until
// it ran out of file descriptors.
func TestProxyDoesNotProxyToItself(t *testing.T) {
	st := store.NewMemoryStore()
	p := New(st, nil, nil, nil)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) > 20 {
			http.Error(w, "loop", http.StatusTeapot)
			return
		}
		p.ServeHTTP(w, r)
	}))
	defer srv.Close()
	defer p.Close()
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusLoopDetected || hits.Load() > 2 {
		t.Fatalf("status %d after %d requests, want 508 after 2", resp.StatusCode, hits.Load())
	}
}

// A client that vanished mid-upload had its partial body sent on as complete.
func TestIncompleteUploadIsNotForwarded(t *testing.T) {
	var got atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got.Add(1) }))
	defer up.Close()
	r := newMITMRig(t, up)
	tc := r.dialMITM("http/1.1")
	io.WriteString(tc, "POST /pay HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\namount=1")
	tc.CloseWrite()
	io.Copy(io.Discard, tc)
	if got.Load() != 0 {
		t.Fatal("a truncated upload was forwarded as a complete request")
	}
}

// Whatever the proxy did not read of a refused upload must never be parsed as
// the next request on the connection.
func TestUndrainedBodyClosesTheConnection(t *testing.T) {
	var paths atomic.Value
	paths.Store("")
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths.Store(paths.Load().(string) + r.URL.Path + " ")
	}))
	defer up.Close()
	r := newMITMRig(t, up) // the upstream answers without reading the body
	r.pxy.maxBodyBytes = 1 << 10
	tc := r.dialMITM("http/1.1")
	pad := strings.Repeat("\r\n", 6<<20) // blank lines before a request are skipped
	smuggled := "GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n"
	go func() {
		fmt.Fprintf(tc, "POST /first HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", len(pad)+len(smuggled)*2000)
		io.WriteString(tc, pad+strings.Repeat(smuggled, 2000))
	}()
	tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.Copy(io.Discard, tc)
	if got := paths.Load().(string); strings.Contains(got, "smuggled") {
		t.Fatalf("body bytes were parsed as a request: upstream saw %.60q", got)
	}
}

func TestRequestReachesUpstreamUnchanged(t *testing.T) {
	type seen struct{ host, uri, ua string }
	ch := make(chan seen, 1)
	up := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, hasUA := r.Header["User-Agent"]
		ch <- seen{r.Host, r.RequestURI, fmt.Sprint(hasUA, r.UserAgent())}
	}))
	defer up.Close()
	r := newMITMRig(t, up)
	tc := r.dialMITM("http/1.1")
	io.WriteString(tc, "GET /search? HTTP/1.1\r\nHost: tenant.example\r\n\r\n")
	if _, err := http.ReadResponse(bufio.NewReader(tc), nil); err != nil {
		t.Fatal(err)
	}
	if got, want := <-ch, (seen{"tenant.example", "/search?", "false"}); got != want {
		t.Fatalf("upstream saw %+v, want %+v", got, want)
	}
	f := waitFlow(t, r.st, func(f *model.Flow) bool { return f.State == model.FlowCompleted && f.Request != nil })
	if got := model.HeaderGet(f.Request.Headers, "Host"); got != "tenant.example" {
		t.Fatalf("recorded Host = %q", got)
	}
}

func TestDefaultPortIsNotPartOfTheHost(t *testing.T) {
	in := &inbound{req: httptest.NewRequest("GET", "/a", nil), scheme: "https", host: "example.com:443"}
	if got := in.targetURL().String(); got != "https://example.com/a" {
		t.Fatalf("target = %q", got)
	}
	in.host = "example.com:8443"
	if got := in.targetURL().Host; got != "example.com:8443" {
		t.Fatalf("host = %q", got)
	}
}

// An upstream that dies mid-download must not look like a finished download.
func TestAbortedLargeDownloadIsNotReportedComplete(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(bytes.Repeat([]byte("x"), 64<<10))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	defer up.Close()
	p, _, c := plainRig(t)
	p.maxBodyBytes = 1 << 10
	resp, err := c.Get(up.URL)
	if err != nil {
		return // refusing the whole response is fine too
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("the client saw a clean end of a broken download")
	}
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	io.WriteString(w, s)
	w.Close()
	return b.Bytes()
}

// Browsers always accept gzip, so body rules never matched real traffic.
func TestResponseHooksSeeDecompressedBodies(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(gz("hello world"))
	}))
	defer up.Close()
	p, _, c := plainRig(t)
	edit := true
	p.SetHooks(&Hooks{Response: []ResponseHook{funcRespHook{func(r *Response) error {
		if string(r.Body) != "hello world" {
			t.Errorf("hook saw %q", r.Body)
		}
		if edit {
			r.Body = bytes.Replace(r.Body, []byte("world"), []byte("proxy"), 1)
		}
		return nil
	}}}})
	get := func() (string, string) {
		resp, err := c.Get(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), resp.Header.Get("Content-Encoding")
	}
	if body, enc := get(); body != "hello proxy" || enc != "" {
		t.Fatalf("edited: body %q, encoding %q", body, enc)
	}
	edit = false
	if body, enc := get(); body != string(gz("hello world")) || enc != "gzip" {
		t.Fatalf("an unedited response must pass through byte for byte (encoding %q)", enc)
	}
}

func TestOnlyDecodableEncodingsAreRequested(t *testing.T) {
	var got atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got.Store(r.Header.Get("Accept-Encoding")) }))
	defer up.Close()
	_, _, c := plainRig(t)
	for in, want := range map[string]string{"gzip, deflate, br, zstd": "gzip, deflate, zstd", "br;q=1.0": "identity", "gzip": "gzip"} {
		req, _ := http.NewRequest("GET", up.URL, nil)
		req.Header.Set("Accept-Encoding", in)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got.Load() != want {
			t.Errorf("%q was sent as %q, want %q", in, got.Load(), want)
		}
	}
}

// An unreadable key used to be replaced by a new CA, silently breaking every
// device that trusted the old one.
func TestDamagedCAIsNotReplaced(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if _, err := LoadOrGenerateCA(); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(home, ".config", "ouroboros", "ca-key.pem")
	if err := os.WriteFile(key, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrGenerateCA(); err == nil {
		t.Fatal("want an error naming the damaged file")
	}
	if b, _ := os.ReadFile(key); string(b) != "damaged" {
		t.Fatal("the existing key was overwritten")
	}
}

// Half-closing a tunnel through a wrapped connection cut off the answer.
func TestBufferedConnKeepsHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		c.Write(append([]byte("got "), b...))
	}()
	raw, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := &readBufferedConn{Conn: raw, br: bufio.NewReader(raw)}
	io.WriteString(c, "ping")
	closeWriteOrClose(c)
	if b, err := io.ReadAll(c); err != nil || string(b) != "got ping" {
		t.Fatalf("read %q, %v", b, err)
	}
}

// gRPC and some downloads carry their result in trailers, on both protocols.
func TestTrailersAreRelayed(t *testing.T) {
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Sum")
		io.WriteString(w, "data")
		w.Header().Set("X-Sum", "42")
		w.Header().Set(http.TrailerPrefix+"X-Late", "7")
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	defer up.Close()
	r := newMITMRig(t, up)
	for _, h2 := range []bool{false, true} {
		resp, err := r.client(h2).Get(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != "data" || resp.Trailer.Get("X-Sum") != "42" || resp.Trailer.Get("X-Late") != "7" {
			t.Errorf("h2=%v: body %q, trailers %v, %v", h2, body, resp.Trailer, err)
		}
	}
}

// An extension could send in-scope traffic to a host outside the scope.
func TestHooksCannotLeaveTheScope(t *testing.T) {
	var hits atomic.Int32
	count := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	in, out := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})), httptest.NewServer(count)
	defer in.Close()
	defer out.Close()
	inURL, _ := url.Parse(in.URL)
	outURL, _ := url.Parse(out.URL)
	p := New(store.NewMemoryStore(), nil, exactHost(inURL.Host), nil)
	srv := httptest.NewServer(p)
	defer srv.Close()
	defer p.Close()
	p.SetHooks(&Hooks{Request: []RequestHook{funcReqHook{"move", func(r *Request) error { r.URL.Host = outURL.Host; return nil }}}})
	pu, _ := url.Parse(srv.URL)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := c.Get(in.URL)
	if err == nil {
		resp.Body.Close()
	}
	if hits.Load() != 0 {
		t.Error("the request reached the host outside the scope")
	}
}

type exactHost string

func (h exactHost) Evaluate(u *url.URL) bool { return u.Host == string(h) }
func (h exactHost) Status(u *url.URL) model.ScopeStatus {
	if h.Evaluate(u) {
		return model.ScopeInScope
	}
	return model.ScopeOutOfScope
}

// net/http panics on a status it cannot send, which killed the connection.
func TestHookStatusMustBeSendable(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer up.Close()
	p, _, c := plainRig(t)
	for _, status := range []int{0, 42, 101, 1000} {
		p.SetHooks(&Hooks{Response: []ResponseHook{funcRespHook{func(r *Response) error { r.StatusCode = status; return nil }}}})
		resp, err := c.Get(up.URL)
		if err != nil {
			t.Errorf("status %d: %v", status, err)
			continue
		}
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 999 {
			t.Errorf("status %d was sent as %d", status, resp.StatusCode)
		}
	}
}
