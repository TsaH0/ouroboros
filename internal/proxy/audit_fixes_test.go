package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// A trailer line longer than the 4 KiB read buffer aborted the request.
func TestLongChunkedTrailerIsAccepted(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s:%s", r.URL.Path, b)
	}))
	defer up.Close()
	tc := newMITMRig(t, up).dialMITM("http/1.1")
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(tc, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n"+
		"X-Long: "+strings.Repeat("v", 10_000)+"\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n")
	br := bufio.NewReader(tc)
	for _, want := range []string{"/a:abc", "/b:"} {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := mustRead(resp.Body); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// endlessTrailer is an endless trailer section made of short lines.
type endlessTrailer struct{ sent atomic.Int64 }

func (e *endlessTrailer) Read(p []byte) (int, error) {
	n := copy(p, strings.Repeat("X: y\r\n", len(p)/6+1))
	n -= n % 6
	if e.sent.Add(int64(n)) > 64<<20 {
		return 0, errors.New("read 64 MiB of trailers")
	}
	return n, nil
}

func TestTrailerSectionIsBounded(t *testing.T) {
	src := &endlessTrailer{}
	br := bufio.NewReader(io.MultiReader(strings.NewReader("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"), src))
	req, _, err := readRequestHead(br)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadAll(req.Body); err == nil {
		t.Fatal("endless trailers were accepted")
	}
	if got := src.sent.Load(); got > 4*maxRequestHead {
		t.Fatalf("%d bytes of trailers were read before giving up", got)
	}
}

// Replacing the body of an upload longer than the capture limit leaves the
// rest of the original on the wire, where it was parsed as the next request.
func TestReplacedLargeBodyClosesTheConnection(t *testing.T) {
	var smuggled atomic.Bool
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/smuggled" {
			smuggled.Store(true)
		}
		io.Copy(io.Discard, r.Body)
	}))
	defer up.Close()
	r := newMITMRig(t, up)
	r.pxy.maxBodyBytes = 16
	r.pxy.SetInterceptService(intercept.NewMatcher([]intercept.Rule{{Allow: true}}))
	sub := r.bus.Subscribe(4, bus.Types(msg.InterceptionRequired{}))
	go func() {
		for ev := range sub.C {
			r.pxy.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: ev.(msg.InterceptionRequired).FlowID,
				Edited: &msg.EditedRequest{Body: []byte("short")}})
		}
	}()
	tc := r.dialMITM("http/1.1")
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	rest := "GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n"
	pad := strings.Repeat("\r\n", 9)[:17] + "\n" // one byte over the limit, then blank lines
	fmt.Fprintf(tc, "POST /first HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s%s", len(pad)+len(rest), pad, rest)
	io.Copy(io.Discard, tc)
	if smuggled.Load() {
		t.Fatal("the rest of a replaced body was parsed as a request")
	}
}

func wsHandshake(t *testing.T, c net.Conn, path string) (*bufio.Reader, *http.Response) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return br, resp
}

func TestCloseEndsOpenWebSocketsAndTunnels(t *testing.T) {
	var ext atomic.Value
	up := httptest.NewTLSServer(wsEchoServer(&ext))
	defer up.Close()
	t.Run("websocket", func(t *testing.T) {
		r := newMITMRig(t, up)
		tc := r.dialMITM("http/1.1")
		defer tc.Close()
		br, resp := wsHandshake(t, tc, "/ws")
		if resp.StatusCode != 101 {
			t.Fatal(resp.Status)
		}
		r.pxy.Close()
		if _, err := br.ReadByte(); err == nil || isTimeoutErr(err) {
			t.Fatalf("websocket still open after Close: %v", err)
		}
	})
	t.Run("tunnel", func(t *testing.T) {
		r := newMITMRig(t, up)
		if err := r.pxy.SetOptions(Options{PassThrough: []string{"*"}}); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", r.srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		host := up.Listener.Addr().String()
		io.WriteString(c, "CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		br := bufio.NewReader(c)
		if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 200 {
			t.Fatal(resp, err)
		}
		r.pxy.Close()
		if _, err := br.ReadByte(); err == nil || isTimeoutErr(err) {
			t.Fatalf("tunnel still open after Close: %v", err)
		}
	})
}

// wsHeaderServer refuses the upgrade and reports what the handshake carried.
func wsHeaderServer() *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s auth=%s", r.URL.Path, r.Header.Get("Authorization"))
	}))
}

func TestWebSocketHandshakeRunsRequestHooks(t *testing.T) {
	up := wsHeaderServer()
	defer up.Close()
	r := newMITMRig(t, up)
	r.pxy.SetHooks(&Hooks{Request: []RequestHook{funcReqHook{name: "auth", fn: func(q *Request) error {
		q.Header.Set("Authorization", "Bearer hooked")
		return nil
	}}}})
	tc := r.dialMITM("http/1.1")
	defer tc.Close()
	_, resp := wsHandshake(t, tc, "/ws")
	if got := mustRead(resp.Body); got != "/ws auth=Bearer hooked" {
		t.Fatalf("got %q", got)
	}
	f := waitFlow(t, r.st, func(f *model.Flow) bool { return f.Protocol == model.ProtoWebSocket })
	if !hasTag(f, model.TagModified) {
		t.Fatalf("tags %v", f.Tags)
	}
}

func TestWebSocketHandshakeCanBeIntercepted(t *testing.T) {
	up := wsHeaderServer()
	defer up.Close()
	for _, drop := range []bool{false, true} {
		r := newMITMRig(t, up)
		r.pxy.SetInterceptService(intercept.NewMatcher([]intercept.Rule{{Allow: true}}))
		sub := r.bus.Subscribe(4, bus.Types(msg.InterceptionRequired{}))
		go func() {
			for ev := range sub.C {
				id := ev.(msg.InterceptionRequired).FlowID
				if drop {
					r.pxy.HandleInterceptCommandDrop(msg.DropInterceptedFlow{FlowID: id})
				} else {
					r.pxy.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: id, Edited: &msg.EditedRequest{URL: "/edited"}})
				}
			}
		}()
		tc := r.dialMITM("http/1.1")
		_, resp := wsHandshake(t, tc, "/ws")
		body := mustRead(resp.Body)
		tc.Close()
		if drop && resp.StatusCode != http.StatusForbidden || !drop && body != "/edited auth=" {
			t.Fatalf("drop=%v: %s %q", drop, resp.Status, body)
		}
	}
}

// invisibleClient serves r behind an invisible listener and returns a client that
// connects to it directly, trusting only the upstream's own certificate.
func invisibleClient(t *testing.T, r *mitmRig) *http.Client {
	t.Helper()
	_, port, _ := net.SplitHostPort(r.upstream.Listener.Addr().String())
	if err := r.pxy.SetInvisiblePort(port); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: r.pxy}
	go hs.Serve(r.pxy.WrapListener(l))
	t.Cleanup(func() { hs.Close() })
	roots := r.upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				return nil, err
			}
			// SNI localhost routes to the upstream; its certificate says example.com.
			tc := tls.Client(c, &tls.Config{ServerName: "localhost", InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
				if _, err := s.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots}); err != nil {
					return fmt.Errorf("not the upstream's certificate: %w", err)
				}
				return nil
			}})
			return tc, tc.HandshakeContext(ctx)
		},
	}}
}

func TestInvisibleTLSHonoursPassThroughAndScope(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "direct") }))
	defer up.Close()
	for _, name := range []string{"pass-through", "out of scope"} {
		t.Run(name, func(t *testing.T) {
			r := newMITMRig(t, up)
			if name == "pass-through" {
				if err := r.pxy.SetOptions(Options{PassThrough: []string{"localhost"}}); err != nil {
					t.Fatal(err)
				}
			} else {
				r.pxy.scope = hostScope(t, "in-scope.test")
			}
			resp, err := invisibleClient(t, r).Get("https://localhost/x")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if got := mustRead(resp.Body); got != "direct" {
				t.Fatalf("got %q", got)
			}
			f := waitFlow(t, r.st, func(f *model.Flow) bool { return f.State == model.FlowCompleted })
			if f.Request != nil || !strings.HasPrefix(f.Host, "localhost:") {
				t.Fatalf("tunnel flow: host %q request %v", f.Host, f.Request)
			}
		})
	}
}

func TestInvisiblePortIsValidated(t *testing.T) {
	p := New(store.NewMemoryStore(), nil, nil, nil)
	for _, bad := range []string{"", "0", "65536", "https"} {
		if p.SetInvisiblePort(bad) == nil {
			t.Errorf("port %q accepted", bad)
		}
	}
	if err := p.SetInvisiblePort("8443"); err != nil {
		t.Fatal(err)
	}
}

// The legacy CA was copied over the current one on every start, undoing a
// rotation for as long as the old directory existed.
func TestLegacyCADoesNotReplaceTheCurrentOne(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	save := func(dir string) *CACert {
		d := filepath.Join(home, ".config", dir)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		ca, err := generateCA()
		if err != nil {
			t.Fatal(err)
		}
		if err := saveCAToDisk(ca, filepath.Join(d, "ca.pem"), filepath.Join(d, "ca-key.pem")); err != nil {
			t.Fatal(err)
		}
		return ca
	}
	save("sentinel")
	current := save("ouroboros")
	got, err := LoadOrGenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	if !got.X509.Equal(current.X509) {
		t.Fatal("the legacy CA replaced the current one")
	}
}
