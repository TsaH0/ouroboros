package session

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/proxy"
)

func TestMacroRefreshesTokenWithTTL(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		fmt.Fprintf(w, `<input name="csrf" value="tok%d">`, n)
	}))
	defer srv.Close()
	h := New(nil)
	now := time.Unix(0, 0)
	h.now = func() time.Time { return now }
	err := h.Set([]Rule{{Name: "csrf", Enabled: true, Hosts: "*.example.com", MacroURL: srv.URL + "/form",
		Extract: `name="csrf" value="(\w+)"`, Target: "header:X-CSRF-Token", TTL: time.Minute}})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(host string) *proxy.Request {
		u, _ := url.Parse("https://" + host + "/act")
		return &proxy.Request{Method: "POST", URL: u, Header: http.Header{}}
	}
	r := mk("api.example.com")
	if err := h.Apply(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if r.Header.Get("X-CSRF-Token") != "tok1" {
		t.Fatalf("%v", r.Header)
	}
	r = mk("api.example.com:8443")
	_ = h.Apply(context.Background(), r)
	if r.Header.Get("X-CSRF-Token") != "tok1" || calls.Load() != 1 {
		t.Fatal("cached value should be reused within TTL")
	}
	now = now.Add(2 * time.Minute)
	r = mk("api.example.com")
	_ = h.Apply(context.Background(), r)
	if r.Header.Get("X-CSRF-Token") != "tok2" {
		t.Fatal("expired value should be refreshed")
	}
	other := mk("other.org")
	_ = h.Apply(context.Background(), other)
	if other.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("rule applied outside its hosts")
	}
}

func TestParamTargetAndTemplate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Token", "abc")
	}))
	defer srv.Close()
	h := New(nil)
	_ = h.Set([]Rule{
		{Name: "q", Enabled: true, MacroURL: srv.URL, Extract: `X-Token: (\w+)`, Target: "param:t"},
		{Name: "auth", Enabled: true, MacroURL: srv.URL, Extract: `X-Token: (\w+)`, Target: "header:Authorization", Template: "Bearer {{value}}"},
	})
	u, _ := url.Parse("https://x/y?a=1")
	r := &proxy.Request{URL: u, Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, Body: []byte("t=old&z=1")}
	if err := h.Apply(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if string(r.Body) != "t=abc&z=1" || r.URL.Query().Get("t") != "" || r.Header.Get("Authorization") != "Bearer abc" {
		t.Fatalf("body %s url %s auth %s", r.Body, r.URL, r.Header.Get("Authorization"))
	}
}

func TestValidationAndExtractFailure(t *testing.T) {
	h := New(nil)
	for _, bad := range []Rule{
		{Name: "a", Enabled: true, MacroURL: "/relative", Extract: "(x)", Target: "header:A"},
		{Name: "b", Enabled: true, MacroURL: "http://x", Extract: "x", Target: "header:A"},
		{Name: "c", Enabled: true, MacroURL: "http://x", Extract: "(x)", Target: "cookie:A"},
	} {
		if h.Set([]Rule{bad}) == nil {
			t.Errorf("rule %s accepted", bad.Name)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_ = h.Set([]Rule{{Name: "m", Enabled: true, MacroURL: srv.URL, Extract: `(never)`, Target: "header:A"}})
	u, _ := url.Parse("https://x/")
	if err := h.Apply(context.Background(), &proxy.Request{URL: u, Header: http.Header{}}); err == nil {
		t.Fatal("expected extract error")
	}
}

// Macros went out directly even when the operator had set an upstream proxy.
func TestMacrosUseTheUpstreamProxy(t *testing.T) {
	var viaProxy atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		viaProxy.Add(1)
		fmt.Fprint(w, "token=abc")
	}))
	defer up.Close()
	pu, _ := url.Parse(up.URL)
	h := New(NewClient(func(*http.Request) (*url.URL, error) { return pu, nil }))
	if err := h.Set([]Rule{{Name: "t", Enabled: true, Hosts: "*", MacroURL: "http://login.test/", Extract: `token=(\w+)`, Target: "header:X-T"}}); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://a.test/")
	r := &proxy.Request{Method: "GET", URL: u, Header: http.Header{}}
	if err := h.Apply(context.Background(), r); err != nil || r.Header.Get("X-T") != "abc" || viaProxy.Load() != 1 {
		t.Errorf("header %q, %d requests through the proxy, %v", r.Header.Get("X-T"), viaProxy.Load(), err)
	}
}
