package matchreplace

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/TsaH0/ouroboros/internal/proxy"
)

func TestRequestRules(t *testing.T) {
	e := New()
	err := e.Set([]Rule{
		{Enabled: true, Part: RequestHeader, Match: `^User-Agent: .*$`, Replace: "User-Agent: ouroboros", Regex: true},
		{Enabled: true, Part: RequestHeader, Replace: "X-Bug-Bounty: researcher"},
		{Enabled: true, Part: RequestHeader, Match: "Cookie: tracking=1", Replace: ""},
		{Enabled: true, Part: RequestBody, Match: `"role":"user"`, Replace: `"role":"admin"`},
		{Enabled: true, Part: RequestURL, Match: "/v1/", Replace: "/v2/"},
		{Enabled: false, Part: RequestBody, Match: "admin", Replace: "disabled-rule"},
	})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://a.com/v1/x")
	r := &proxy.Request{Method: "POST", URL: u, Header: http.Header{"User-Agent": {"Mozilla"}, "Cookie": {"tracking=1"}}, Body: []byte(`{"role":"user"}`)}
	if err := e.RequestHook().OnRequest(context.Background(), &proxy.FlowContext{}, r); err != nil {
		t.Fatal(err)
	}
	if r.Header.Get("User-Agent") != "ouroboros" || r.Header.Get("X-Bug-Bounty") != "researcher" || r.Header.Get("Cookie") != "" {
		t.Fatalf("headers %v", r.Header)
	}
	if string(r.Body) != `{"role":"admin"}` || r.URL.Path != "/v2/x" {
		t.Fatalf("body %s url %s", r.Body, r.URL)
	}
}

func TestTruncatedBodyUntouchedAndResponseRules(t *testing.T) {
	e := New()
	_ = e.Set([]Rule{
		{Enabled: true, Part: ResponseBody, Match: "secret", Replace: "*****"},
		{Enabled: true, Part: ResponseHeader, Match: "Content-Security-Policy: ", Replace: "X-Removed-CSP: ", Regex: false},
	})
	r := &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Security-Policy": {"default-src 'self'"}}, Body: []byte("a secret"), Truncated: true}
	_ = e.ResponseHook().OnResponse(context.Background(), &proxy.FlowContext{}, r)
	if string(r.Body) != "a secret" {
		t.Fatal("truncated body must not be rewritten")
	}
	if r.Header.Get("Content-Security-Policy") != "" || r.Header.Get("X-Removed-Csp") == "" {
		t.Fatalf("%v", r.Header)
	}
}

func TestValidationAndPersistence(t *testing.T) {
	e := New()
	if e.Set([]Rule{{Part: RequestBody, Match: "(", Regex: true}}) == nil {
		t.Fatal("bad regex accepted")
	}
	if e.Set([]Rule{{Part: "cookie", Match: "x"}}) == nil {
		t.Fatal("bad part accepted")
	}
	if e.Set([]Rule{{Part: RequestBody}}) == nil {
		t.Fatal("empty body match accepted")
	}
	s, _ := Marshal([]Rule{{ID: "1", Enabled: true, Part: RequestURL, Match: "a", Replace: "b"}})
	got, err := Unmarshal(s)
	if err != nil || len(got) != 1 || got[0].Replace != "b" {
		t.Fatalf("%v %v", got, err)
	}
}
