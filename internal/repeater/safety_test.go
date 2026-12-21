package repeater

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
)

// hostOnlyScope puts a single host:port in scope.
type hostOnlyScope string

func (h hostOnlyScope) Evaluate(u *url.URL) bool { return u.Host == string(h) }
func (h hostOnlyScope) Status(u *url.URL) model.ScopeStatus {
	if h.Evaluate(u) {
		return model.ScopeInScope
	}
	return model.ScopeOutOfScope
}

// Scope was checked for the first URL only, so an in-scope server could send
// the Repeater, cookies included, anywhere with a redirect.
func TestRedirectsStayInScope(t *testing.T) {
	var hits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		io.WriteString(w, "outside")
	}))
	defer outside.Close()
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/steal", http.StatusFound)
	}))
	defer inside.Close()
	s := NewHTTPService(hostOnlyScope(strings.TrimPrefix(inside.URL, "http://")))
	edits := Edits{Method: "GET", URL: inside.URL, FollowRedirects: true}
	for _, h2 := range []bool{false, true} {
		res, err := s.Send(context.Background(), nil, edits, h2, false)
		if err != nil {
			t.Fatal(err)
		}
		if hits.Load() != 0 || res.Response.StatusCode != http.StatusFound {
			t.Fatalf("h2=%v: %d requests left the scope, status %d", h2, hits.Load(), res.Response.StatusCode)
		}
		if !strings.Contains(res.Flow.Notes, "out of scope") {
			t.Fatalf("the flow does not say why the redirect was not followed: %q", res.Flow.Notes)
		}
	}
	if msg, err := s.Replay(context.Background(), nil, edits); err != nil || msg.StatusCode != http.StatusFound || hits.Load() != 0 {
		t.Fatalf("Replay: %v %v, %d requests left the scope", msg, err, hits.Load())
	}
	res, err := s.Send(context.Background(), nil, edits, false, true)
	if err != nil || string(res.Response.Body) != "outside" {
		t.Fatalf("an override must follow the redirect: %v %v", res, err)
	}
}

func TestRequestIsSentAsTyped(t *testing.T) {
	var got http.Header
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	io.WriteString(zw, "hi")
	zw.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(gz.Bytes())
	}))
	defer srv.Close()
	res, err := NewHTTPService(nil).Send(context.Background(), nil, Edits{Method: "GET", URL: srv.URL,
		Headers: map[string][]string{"Proxy-Authorization": {"Basic c2VjcmV0"}, "Proxy-Connection": {"keep-alive"}}}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"User-Agent", "Accept-Encoding", "Proxy-Authorization", "Proxy-Connection"} {
		if v, ok := got[h]; ok {
			t.Errorf("the server received %s: %q", h, v)
		}
	}
	if !bytes.Equal(res.Response.Body, gz.Bytes()) || model.HeaderGet(res.Response.Headers, "Content-Encoding") != "gzip" {
		t.Errorf("the response was altered: %q %v", res.Response.Body, res.Response.Headers)
	}
}

func TestHTTP2IsOnlyUsedWhenAsked(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Proto) }))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	s := NewHTTPService(nil)
	for _, c := range []*http.Client{s.client, s.h2} {
		c.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		c.Transport.(*http.Transport).TLSClientConfig.NextProtos = nil
	}
	for h2, want := range map[bool]string{false: "HTTP/1.1", true: "HTTP/2.0"} {
		res, err := s.Send(context.Background(), nil, Edits{Method: "GET", URL: srv.URL, Headers: map[string][]string{"Connection": {"keep-alive, Upgrade"}}}, h2, false)
		if err != nil || string(res.Response.Body) != want {
			t.Errorf("http2=%v: %v %v", h2, res, err)
		}
	}
}

// Sends went out directly although an upstream proxy was configured, which
// reveals the tester's own address.
func TestUpstreamProxyIsUsed(t *testing.T) {
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "via proxy ", r.URL) }))
	defer px.Close()
	pu, _ := url.Parse(px.URL)
	s := NewHTTPService(nil)
	s.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return pu, nil }, nil)
	for _, h2 := range []bool{false, true} {
		res, err := s.Send(context.Background(), nil, Edits{Method: "GET", URL: "http://target.invalid/a"}, h2, false)
		if err != nil || string(res.Response.Body) != "via proxy http://target.invalid/a" {
			t.Fatalf("http2=%v: %v %v", h2, res, err)
		}
	}
}
