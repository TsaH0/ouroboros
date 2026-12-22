package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/bus"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/store"
)

func mk(scheme, u string, reqH, respH map[string][]string, body string) *model.Flow {
	return &model.Flow{ID: "F" + u, Scheme: scheme, Host: "app.example.com",
		Request:  &model.Message{Method: "GET", URL: u, Headers: reqH},
		Response: &model.Message{StatusCode: 200, Headers: respH, Body: []byte(body)}}
}

func checkIDs(fs []*model.Finding) map[string]bool {
	out := map[string]bool{}
	for _, f := range fs {
		out[strings.SplitN(f.CheckID, ":", 2)[0]] = true
	}
	return out
}

func TestBuiltinChecksFire(t *testing.T) {
	st := store.NewMemoryStore()
	e := New(st, nil)
	html := map[string][]string{"Content-Type": {"text/html"}}
	cases := []struct {
		flow *model.Flow
		want string
	}{
		{mk("https", "https://app.example.com/", nil, html, "<html>"), "missing-security-headers"},
		{mk("https", "https://app.example.com/login", nil, map[string][]string{"Set-Cookie": {"sessionid=abc; Path=/"}}, ""), "cookie-flags"},
		{mk("https", "https://app.example.com/api", map[string][]string{"Origin": {"https://evil.test"}},
			map[string][]string{"Access-Control-Allow-Origin": {"https://evil.test"}, "Access-Control-Allow-Credentials": {"true"}}, "{}"), "cors-misconfig"},
		{mk("https", "https://app.example.com/app.js", nil, nil, `var k = "AKIAIOSFODNN7EXAMPLE";`), "secret-exposure"},
		{mk("https", "https://app.example.com/err", nil, nil, "Traceback (most recent call last):\n File x"), "verbose-error"},
		{mk("https", "https://app.example.com/search?q=zebra42", nil, map[string][]string{"Content-Type": {"text/html"}, "Content-Security-Policy": {"default-src 'self'; frame-ancestors 'none'"}, "X-Content-Type-Options": {"nosniff"}, "Strict-Transport-Security": {"max-age=1"}}, "<p>results for zebra42</p>"), "reflected-input"},
		{mk("https", "https://app.example.com/cb?token=abcdef", nil, nil, ""), "sensitive-in-url"},
		{mk("https", "https://app.example.com/", nil, map[string][]string{"Server": {"nginx/1.18.0"}}, ""), "version-disclosure"},
		{mk("http", "http://app.example.com/", map[string][]string{"Authorization": {"Basic dTpw"}}, nil, ""), "cleartext-credentials"},
		{mk("https", "https://app.example.com/files/", nil, html, "<title>Index of /files</title>"), "directory-listing"},
	}
	for _, c := range cases {
		got := checkIDs(e.Scan(context.Background(), c.flow))
		if !got[c.want] {
			t.Errorf("%s: got %v", c.want, got)
		}
	}
}

func TestCleanResponseRaisesNothingAndSameSiteCORSIsQuiet(t *testing.T) {
	e := New(store.NewMemoryStore(), nil)
	f := mk("https", "https://app.example.com/api", map[string][]string{"Origin": {"https://www.example.com"}},
		map[string][]string{"Content-Type": {"application/json"}, "X-Content-Type-Options": {"nosniff"}, "Strict-Transport-Security": {"max-age=1"}, "Access-Control-Allow-Origin": {"https://www.example.com"}, "Access-Control-Allow-Credentials": {"true"}}, `{"ok":true}`)
	if got := e.Scan(context.Background(), f); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got[0])
	}
}

func TestDedupScopeAndBusEvents(t *testing.T) {
	st := store.NewMemoryStore()
	b := bus.New()
	defer b.Close()
	sub := b.Subscribe(16, bus.Types(msg.FindingRaised{}))
	e := New(st, b)
	f := mk("https", "https://app.example.com/err?x=1", nil, nil, "Traceback (most recent call last)")
	f2 := mk("https", "https://app.example.com/err?x=2", nil, nil, "Traceback (most recent call last)")
	if n := len(e.Scan(context.Background(), f)); n != 1 {
		t.Fatalf("first scan %d", n)
	}
	if n := len(e.Scan(context.Background(), f2)); n != 0 {
		t.Fatalf("duplicate raised %d", n)
	}
	all, _ := st.ListFindings(context.Background(), store.FindingFilter{})
	if len(all) != 1 || len(all[0].FlowIDs) != 2 {
		t.Fatalf("%+v", all)
	}
	select {
	case <-sub.C:
	case <-time.After(time.Second):
		t.Fatal("no FindingRaised event")
	}
	e.SetInScopeOnly(true)
	oos := mk("https", "https://other/x", nil, nil, "Traceback (most recent call last)")
	oos.ScopeStatus = model.ScopeOutOfScope
	if e.Scan(context.Background(), oos) != nil {
		t.Fatal("out-of-scope flow scanned")
	}
}

type panicky struct{}

func (panicky) ID() string                      { return "panicky" }
func (panicky) Run(*model.Flow) []model.Finding { panic("bad check") }

func TestAsyncWorkersAndPanickingCheck(t *testing.T) {
	st := store.NewMemoryStore()
	e := New(st, nil)
	e.AddCheck(panicky{})
	e.Start(2)
	e.Submit(mk("https", "https://app.example.com/e", nil, nil, "goroutine 1 [running]:"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if all, _ := st.ListFindings(context.Background(), store.FindingFilter{}); len(all) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.Close()
	if s, _ := e.Stats(); s != 1 {
		t.Fatalf("scanned %d", s)
	}
	if all, _ := st.ListFindings(context.Background(), store.FindingFilter{}); len(all) != 1 {
		t.Fatalf("findings %d", len(all))
	}
}

// Evidence goes to findings.json, the UI and AI agents.
func TestCookieEvidenceHasNoValue(t *testing.T) {
	e := New(store.NewMemoryStore(), nil)
	got := e.Scan(context.Background(), mk("https", "https://app.example.com/login", nil,
		map[string][]string{"Set-Cookie": {"sessionid=s3cr3t; Path=/; Domain=example.com"}}, ""))
	if len(got) != 1 || strings.Contains(got[0].Evidence, "s3cr3t") || !strings.Contains(got[0].Evidence, "Path=/; Domain=example.com") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestCompressedBodiesAreScanned(t *testing.T) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(strings.Repeat("var k = 1;\n", 50) + `var k = "AKIAIOSFODNN7EXAMPLE";` + strings.Repeat("\nvar k = 1;", 50)))
	zw.Close()
	e := New(store.NewMemoryStore(), nil)
	f := mk("https", "https://app.example.com/app.js", nil, map[string][]string{"Content-Encoding": {"gzip"}}, b.String())
	if got := checkIDs(e.Scan(context.Background(), f)); !got["secret-exposure"] {
		t.Fatalf("findings = %v", got)
	}
	if f.Response.Headers["Content-Encoding"] == nil || !bytes.Equal(f.Response.Body, b.Bytes()) {
		t.Fatal("scanning changed the flow")
	}
}

func TestInScopeOnlySkipsUnknownScope(t *testing.T) {
	e := New(store.NewMemoryStore(), nil)
	e.SetInScopeOnly(true)
	f := mk("https", "https://app.example.com/", nil, map[string][]string{"Server": {"nginx/1.18.0"}}, "")
	for _, status := range []model.ScopeStatus{model.ScopeUnknown, model.ScopeOutOfScope, ""} {
		f.ScopeStatus = status
		if got := e.Scan(context.Background(), f); len(got) != 0 {
			t.Errorf("%q: %d findings, want none", status, len(got))
		}
	}
	f.ScopeStatus = model.ScopeInScope
	if got := e.Scan(context.Background(), f); len(got) != 1 {
		t.Errorf("in scope: %d findings, want 1", len(got))
	}
}

func TestSameSiteKnowsPublicSuffixes(t *testing.T) {
	for _, c := range []struct {
		origin, host string
		want         bool
	}{
		{"https://evil.co.uk", "bank.co.uk", false},
		{"https://a.github.io", "b.github.io", false},
		{"https://www.bank.co.uk", "api.bank.co.uk:8443", true},
		{"http://localhost:3000", "localhost:8080", true},
		{"http://10.1.2.3", "10.9.2.3", false},
	} {
		if got := sameSite(c.origin, c.host); got != c.want {
			t.Errorf("sameSite(%s, %s) = %v", c.origin, c.host, got)
		}
	}
}

// In CI the process ends right after the last request; flows still queued
// must be scanned or --fail-on passes a build it should fail.
func TestCloseScansWhatIsQueued(t *testing.T) {
	e := New(store.NewMemoryStore(), nil)
	for range 200 {
		e.Submit(mk("https", "https://app.example.com/", nil, nil, ""))
	}
	e.Start(1)
	e.Close()
	if n, _ := e.Stats(); n != 200 {
		t.Fatalf("scanned %d of 200 queued flows", n)
	}
}
