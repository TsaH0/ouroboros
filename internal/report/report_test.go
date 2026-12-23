package report

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
)

// These values are synthetic, non-credential fixtures for redaction tests.
// Construct them from explicit test data rather than embedding opaque literals.
var (
	jwtSample = strings.Join([]string{
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"redaction-test"}`)),
		base64.RawURLEncoding.EncodeToString([]byte("not a signature")),
	}, ".")
	hexToken = hex.EncodeToString([]byte("redaction-test-value"))
)

func TestRedact(t *testing.T) {
	cases := []struct{ in, want string }{
		// Kept: a report must stay useful.
		{"missing: Strict-Transport-Security, X-Content-Type-Options", ""},
		{"query parameters: password, token", ""},
		{"Server: nginx/1.18.0", ""},
		{"uses basic authentication over HTTP", ""},
		{"see https://shop.test/orders/17?page=2&sort=asc", ""},
		{"https://shop.test/u/123e4567-e89b-12d3-a456-426614174000", ""},
		// Removed.
		{"Set-Cookie: sid=abc123; Path=/; Secure", "Set-Cookie: sid=…; Path=/; Secure"},
		{"Cookie: a=1; sid=abc123", "Cookie: a=…; sid=…"},
		{"Authorization: Bearer abc.def", "Authorization: Bearer REDACTED"},
		{"authorization: s3cr3t", "authorization: REDACTED"},
		{"sent Basic dXNlcjpwYXNz to it", "sent Basic REDACTED to it"},
		{`{"access_token": "abc", "n": 1}`, `{"access_token": REDACTED, "n": 1}`},
		{"password=hunter2&n=1", "password=REDACTED&n=1"},
		{"body has " + jwtSample + " in it", "body has REDACTED in it"},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY----- x", "REDACTED PRIVATE KEY x"},
		{"-----BEGIN PRIVATE KEY-----\nMIIabc", "REDACTED PRIVATE KEY"},
		{"first seen on https://a.test/x?token=abc&id=1", "first seen on https://a.test/x?token=REDACTED&id=1"},
	}
	for _, c := range cases {
		if c.want == "" {
			c.want = c.in
		}
		if got := Redact(c.in); got != c.want {
			t.Errorf("Redact(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
		if again := Redact(c.want); again != c.want {
			t.Errorf("not stable: %q became %q", c.want, again)
		}
	}
}

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://user:pw@a.test:8443/x":                              "https://a.test:8443/x",
		"https://a.test/reset/" + hexToken + "/go":                   "https://a.test/reset/REDACTED/go",
		"https://a.test/cb?code=xy&page=1#access_token=abc&x=1":      "https://a.test/cb?code=REDACTED&page=1#access_token=REDACTED&x=1",
		"https://a.test/x;jsessionid=AB12?q=" + jwtSample:            "https://a.test/x;jsessionid=REDACTED?q=REDACTED",
		"https://a.test/?next=https%3A%2F%2Fb.test%2F%3Ftoken%3Dabc": "https://a.test/?next=https%3A%2F%2Fb.test%2F%3Ftoken%3DREDACTED",
		"https://a.test/a%20b/?id=1&empty=&token=":                   "https://a.test/a%20b/?id=1&empty=&token=",
		"https://a.test/%zz?token=abc":                               "(unreadable URL)",
		"https://a.test/?" + hexToken:                                "https://a.test/?REDACTED",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func FuzzRedact(f *testing.F) {
	f.Add("Cookie: a=b https://x.test/%zz?token=1")
	f.Add("https://https://a?=://")
	f.Fuzz(func(t *testing.T, s string) {
		// Must end, and must catch a credential whatever stands before it.
		if out := Redact(s + "\npassword=hunter2secret"); strings.Contains(out, "hunter2secret") {
			t.Errorf("leaked: %q", out)
		}
	})
}

func hostile() []*model.Finding {
	return []*model.Finding{
		{ID: "1", CheckID: "cookie-flags:<b>", Title: "Cookie <script>alert(1)</script> @octocat [x](javascript:1)", Severity: model.SeverityInfo,
			Host: "a.test:8443", URL: "https://a.test:8443/../x/%2e%2e/y?token=topsecret&q=%22", Evidence: "```\n# not a heading\n````\x1b[31m\u202e", Status: model.FindingOpen},
		{ID: "2", CheckID: "cookie-flags:sid", Title: "Cookie sid without HttpOnly", Severity: model.SeverityLow, Confidence: model.ConfidenceCertain,
			Host: "a.test", URL: "https://a.test/", Evidence: "Set-Cookie: sid=topsecret; Path=/", Notes: "password: topsecret", Detail: "why", Remediation: "fix", Status: model.FindingConfirmed},
		{ID: "3", CheckID: "x", Title: "wrong", Severity: model.SeverityCritical, URL: "https://a.test/fp", Status: model.FindingFalsePositive},
		{ID: "4", CheckID: "mine", Severity: "urgent", Host: "::1", Status: model.FindingOpen},
	}
}

func TestEveryFormatHidesSecretsAndEscapes(t *testing.T) {
	r := New(hostile(), time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC))
	if len(r.Findings) != 3 || r.FalsePositives != 1 || r.Findings[0].ID != "2" {
		t.Fatalf("%d findings, %d false positives, first %s", len(r.Findings), r.FalsePositives, r.Findings[0].ID)
	}
	for _, format := range []Format{HTML, Markdown, SARIF, JSON} {
		var b bytes.Buffer
		if err := r.Write(&b, format); err != nil {
			t.Fatal(format, err)
		}
		out := b.String()
		for _, bad := range []string{"topsecret", "<script", "\x1b", "\u202e", "/fp"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s contains %q", format, bad)
			}
		}
		if !strings.Contains(out, "without HttpOnly") {
			t.Errorf("%s lacks a finding", format)
		}
	}
	var md bytes.Buffer
	_ = r.Write(&md, Markdown)
	for _, bad := range []string{"@octocat", "[x]("} {
		if strings.Contains(md.String(), bad) {
			t.Errorf("Markdown contains %q", bad)
		}
	}
	if !strings.Contains(md.String(), "`````text\n") {
		t.Error("the evidence can close its code block")
	}
}

func TestSARIFMeetsCodeScanningRules(t *testing.T) {
	var b bytes.Buffer
	if err := New(hostile(), time.Now()).Write(&b, SARIF); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	rules := log.Runs[0].Tool.Driver.Rules
	score := map[string]any{}
	for _, rule := range rules {
		if rule.ShortDescription.Text == "" || rule.FullDescription.Text == "" || rule.Help.Text == "" {
			t.Errorf("rule %s lacks a required text", rule.ID)
		}
		score[rule.ID] = rule.Properties["security-severity"]
	}
	if score["cookie-flags/low"] != "2.5" || score["cookie-flags/info"] != nil || len(rules) != 3 {
		t.Errorf("one check with two severities needs two rules: %v", score)
	}
	want := []string{"a.test", "a.test_8443/x/%2e%2e/y", "1"}
	for i, res := range log.Runs[0].Results {
		if rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("result %d points to rule %d", i, res.RuleIndex)
		}
		uri := res.Locations[0].Physical.Artifact.URI
		u, err := url.Parse(uri)
		if err != nil || u.IsAbs() || strings.HasPrefix(uri, "/") || !strings.Contains(uri, want[i]) {
			t.Errorf("location %q (%v)", uri, err)
		}
		if res.Fingerprints["primaryLocationLineHash"] == "" {
			t.Errorf("result %d has no fingerprint", i)
		}
	}
	b.Reset()
	_ = New(nil, time.Now()).Write(&b, SARIF)
	if !strings.Contains(b.String(), `"results": []`) || !strings.Contains(b.String(), `"rules": []`) {
		t.Error("an empty report must hold empty lists, not null")
	}
}

func TestWriteFile(t *testing.T) {
	r := New(nil, time.Now())
	path := filepath.Join(t.TempDir(), "r.html")
	if err := r.WriteFile(path, HTML, false); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if err := r.WriteFile(path, JSON, false); err == nil {
		t.Error("an existing file was replaced")
	}
	if err := r.WriteFile(path, JSON, true); err != nil {
		t.Error(err)
	}
}

func TestFormats(t *testing.T) {
	for path, want := range map[string]Format{"a.HTML": HTML, "b.md": Markdown, "c.sarif": SARIF, "d.json": JSON, "e.txt": "", "f": ""} {
		if got, err := FormatOf(path); got != want || (err != nil) != (want == "") {
			t.Errorf("FormatOf(%q) = %q, %v", path, got, err)
		}
	}
	if f, err := ParseFormat("MD"); f != Markdown || err != nil {
		t.Error(f, err)
	}
}
