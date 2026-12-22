package audit

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/store"
)

func scan(f *model.Flow) []*model.Finding {
	return New(store.NewMemoryStore(), nil).Scan(context.Background(), f)
}

func find(fs []*model.Finding, id string) *model.Finding {
	i := slices.IndexFunc(fs, func(f *model.Finding) bool { return f.CheckID == id })
	if i < 0 {
		return nil
	}
	return fs[i]
}

func TestHeadersSpelledInTwoWaysAreAllChecked(t *testing.T) {
	h := map[string][]string{"Set-Cookie": {"sid=a"}, "set-cookie": {"auth=b"}}
	for range 20 { // map order is random
		fs := scan(mk("https", "https://app.example.com/", nil, h, ""))
		if find(fs, "cookie-flags:sid") == nil || find(fs, "cookie-flags:auth") == nil {
			t.Fatal("a Set-Cookie header was ignored")
		}
	}
}

func TestFrameAncestorsIsFoundInAnyPolicy(t *testing.T) {
	h := map[string][]string{"Content-Type": {"text/html"}, "X-Content-Type-Options": {"nosniff"}, "Strict-Transport-Security": {"max-age=1"},
		"Content-Security-Policy": {"default-src 'self'", "Frame-Ancestors 'none'"}}
	if f := find(scan(mk("https", "https://app.example.com/", nil, h, "")), "missing-security-headers"); f != nil {
		t.Fatalf("raised %q", f.Evidence)
	}
}

func TestAPIResponsesAreCheckedOncePerHost(t *testing.T) {
	e := New(store.NewMemoryStore(), nil)
	api := map[string][]string{"Content-Type": {"application/json"}}
	f := find(e.Scan(context.Background(), mk("https", "https://app.example.com/v1/a", nil, api, "{}")), "missing-security-headers:api")
	if f == nil || !strings.Contains(f.Evidence, "Strict-Transport-Security") || !strings.Contains(f.Evidence, "X-Content-Type-Options") {
		t.Fatalf("got %+v", f)
	}
	if strings.Contains(f.Evidence, "Content-Security-Policy") {
		t.Fatalf("an API response needs no CSP: %q", f.Evidence)
	}
	if again := e.Scan(context.Background(), mk("https", "https://app.example.com/v1/b", nil, api, "{}")); find(again, "missing-security-headers:api") != nil {
		t.Fatal("raised again for another path of the same host")
	}
	img := map[string][]string{"Content-Type": {"image/png"}}
	if fs := scan(mk("https", "https://app.example.com/a.png", nil, img, "x")); len(fs) != 0 {
		t.Fatalf("image raised %v", fs[0].Title)
	}
}

const awsKey = "AKIAIOSFODNN7EXAMPLE"

func TestSecretsAreFoundInLargeBodiesAndHeaders(t *testing.T) {
	const id = "secret-exposure:AWS access key ID"
	defer func(n int) { maxSecretScan = n }(maxSecretScan)
	maxSecretScan = 1000
	if find(scan(mk("https", "https://app.example.com/big.js", nil, nil, awsKey+strings.Repeat(" ", 1000))), id) == nil {
		t.Error("a body over the limit was skipped")
	}
	f := find(scan(mk("https", "https://app.example.com/", nil, map[string][]string{"X-Debug": {"key=" + awsKey}}, "")), id)
	if f == nil {
		t.Fatal("a response header was not searched")
	}
	if !strings.Contains(f.Evidence, "X-Debug") || strings.Contains(f.Evidence, awsKey) {
		t.Errorf("evidence %q should name the header and hide the key", f.Evidence)
	}
}
