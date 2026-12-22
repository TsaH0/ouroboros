package audit

import (
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/TsaH0/ouroboros/internal/httpenc"
	"github.com/TsaH0/ouroboros/internal/model"
)

// CheckFunc adapts a function to Check.
type CheckFunc struct {
	Name string
	Fn   func(f *model.Flow) []model.Finding
}

func (c CheckFunc) ID() string                        { return c.Name }
func (c CheckFunc) Run(f *model.Flow) []model.Finding { return c.Fn(f) }

// BuiltinChecks returns the passive checks shipped with Ouroboros.
func BuiltinChecks() []Check {
	return []Check{
		CheckFunc{"missing-security-headers", checkSecurityHeaders},
		CheckFunc{"cookie-flags", checkCookies},
		CheckFunc{"cors-misconfig", checkCORS},
		CheckFunc{"secret-exposure", checkSecrets},
		CheckFunc{"verbose-error", checkVerboseErrors},
		CheckFunc{"reflected-input", checkReflection},
		CheckFunc{"sensitive-in-url", checkSensitiveURL},
		CheckFunc{"version-disclosure", checkVersionDisclosure},
		CheckFunc{"cleartext-credentials", checkCleartextAuth},
		CheckFunc{"directory-listing", checkDirectoryListing},
	}
}

func header(m *model.Message, name string) string { return model.HeaderGet(m.Headers, name) }

// headerValues returns every value of a header, however its name is spelled:
// captured headers keep the case they were sent in.
func headerValues(m *model.Message, name string) []string {
	var out []string
	for k, v := range m.Headers {
		if strings.EqualFold(k, name) {
			out = append(out, v...)
		}
	}
	return out
}

func isHTML(f *model.Flow) bool {
	return strings.Contains(model.MIMEOf(f.Response.Headers), "html")
}

// isAPI reports whether the response is structured data for a program.
func isAPI(f *model.Flow) bool {
	mime := model.MIMEOf(f.Response.Headers)
	return strings.HasSuffix(mime, "json") || mime == "application/xml" || mime == "text/xml"
}

// hasDirective reports whether any Content-Security-Policy sets directive.
func hasDirective(policies []string, directive string) bool {
	for _, p := range policies {
		for _, d := range strings.FieldsFunc(p, func(r rune) bool { return r == ';' || r == ',' }) {
			if f := strings.Fields(d); len(f) > 0 && strings.EqualFold(f[0], directive) {
				return true
			}
		}
	}
	return false
}

func checkSecurityHeaders(f *model.Flow) []model.Finding {
	html := isHTML(f)
	if !html && !isAPI(f) || f.Response.StatusCode >= 300 && f.Response.StatusCode < 400 {
		return nil
	}
	var missing []string
	if f.Scheme == "https" && header(f.Response, "Strict-Transport-Security") == "" {
		missing = append(missing, "Strict-Transport-Security")
	}
	if header(f.Response, "X-Content-Type-Options") == "" {
		missing = append(missing, "X-Content-Type-Options")
	}
	if !html {
		if len(missing) == 0 {
			return nil
		}
		// One finding per host: every endpoint of an API has the same gap.
		return []model.Finding{{
			CheckID: "missing-security-headers:api", URL: f.Scheme + "://" + f.Host + "/",
			Title: "Missing security headers on API responses", Severity: model.SeverityInfo, Confidence: model.ConfidenceCertain,
			Evidence:    "missing: " + strings.Join(missing, ", ") + " (first seen on " + truncate(f.Request.URL, 200) + ")",
			Detail:      "API responses lack headers that stop browsers from guessing the content type or falling back to cleartext HTTP.",
			Remediation: "Set X-Content-Type-Options: nosniff and, over HTTPS, Strict-Transport-Security on every response.",
		}}
	}
	csp := headerValues(f.Response, "Content-Security-Policy")
	if len(csp) == 0 {
		missing = append(missing, "Content-Security-Policy")
	}
	if header(f.Response, "X-Frame-Options") == "" && !hasDirective(csp, "frame-ancestors") {
		missing = append(missing, "X-Frame-Options / CSP frame-ancestors")
	}
	if len(missing) == 0 {
		return nil
	}
	return []model.Finding{{
		Title: "Missing security headers", Severity: model.SeverityInfo, Confidence: model.ConfidenceCertain,
		Evidence:    "missing: " + strings.Join(missing, ", "),
		Detail:      "The HTML response lacks headers that harden browsers against MIME sniffing, clickjacking, protocol downgrade and script injection.",
		Remediation: "Set Strict-Transport-Security, X-Content-Type-Options: nosniff, a restrictive Content-Security-Policy and frame-ancestors (or X-Frame-Options).",
	}}
}

func checkCookies(f *model.Flow) []model.Finding {
	var out []model.Finding
	for _, raw := range headerValues(f.Response, "Set-Cookie") {
		c, err := http.ParseSetCookie(raw)
		if err != nil || c.MaxAge < 0 {
			continue
		}
		var weak []string
		if f.Scheme == "https" && !c.Secure {
			weak = append(weak, "Secure")
		}
		if !c.HttpOnly && looksLikeSession(c.Name) {
			weak = append(weak, "HttpOnly")
		}
		if c.SameSite == http.SameSiteDefaultMode && !strings.Contains(strings.ToLower(raw), "samesite") {
			weak = append(weak, "SameSite")
		}
		if len(weak) == 0 {
			continue
		}
		sev := model.SeverityInfo
		if looksLikeSession(c.Name) {
			sev = model.SeverityLow
		}
		out = append(out, model.Finding{
			CheckID: "cookie-flags:" + c.Name, Title: "Cookie " + c.Name + " without " + strings.Join(weak, ", "),
			Severity: sev, Confidence: model.ConfidenceCertain, Evidence: "Set-Cookie: " + truncate(RedactCookie(raw), 200),
			Detail:      "Cookies missing Secure can leak over cleartext; missing HttpOnly exposes them to script; missing SameSite weakens CSRF defences.",
			Remediation: "Set Secure, HttpOnly (for session cookies) and SameSite=Lax or Strict.",
		})
	}
	return out
}

// RedactCookie removes the value from a Set-Cookie header, keeping the name
// and attributes.
func RedactCookie(raw string) string {
	name, rest, ok := strings.Cut(raw, "=")
	if !ok {
		return raw
	}
	if _, attrs, ok := strings.Cut(rest, ";"); ok {
		return name + "=…;" + attrs
	}
	return name + "=…"
}

func looksLikeSession(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"sess", "sid", "auth", "token", "jwt", "login", "remember"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

func checkCORS(f *model.Flow) []model.Finding {
	acao := header(f.Response, "Access-Control-Allow-Origin")
	if acao == "" {
		return nil
	}
	creds := strings.EqualFold(header(f.Response, "Access-Control-Allow-Credentials"), "true")
	origin := header(f.Request, "Origin")
	switch {
	case acao == "null" && creds:
		return []model.Finding{{Title: "CORS trusts the null origin with credentials", Severity: model.SeverityMedium,
			Evidence:    "Access-Control-Allow-Origin: null; Access-Control-Allow-Credentials: true",
			Detail:      "Sandboxed iframes and local files send Origin: null, so any site can read credentialed responses.",
			Remediation: "Never allow the null origin; use an explicit allow-list."}}
	case origin != "" && acao == origin && creds && !sameSite(origin, f.Host):
		return []model.Finding{{Title: "CORS reflects a foreign Origin with credentials", Severity: model.SeverityMedium,
			Confidence:  model.ConfidenceTentative,
			Evidence:    "Origin: " + origin + " → Access-Control-Allow-Origin: " + acao + " with credentials",
			Detail:      "The server echoed a cross-site Origin and allows credentials. If it reflects any origin, other sites can read authenticated responses. Confirm by replaying with an unrelated Origin in Repeater.",
			Remediation: "Validate Origin against an explicit allow-list."}}
	case acao == "*":
		return []model.Finding{{Title: "CORS allows any origin", Severity: model.SeverityInfo, Evidence: "Access-Control-Allow-Origin: *",
			Detail:      "Any site can read this response (without cookies). Fine for public data, a leak for anything user-specific.",
			Remediation: "Restrict the allowed origins if the response is not public."}}
	}
	return nil
}

func sameSite(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return registrable(u.Hostname()) == registrable((&url.URL{Host: host}).Hostname())
}

// registrable returns the registrable domain (eTLD+1) of a host name, or the
// host itself for IP addresses and names without one.
func registrable(h string) string {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if net.ParseIP(h) != nil {
		return h
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
		return d
	}
	return h
}

var secretPatterns = []struct {
	name, sev string
	re        *regexp.Regexp
}{
	{"AWS access key ID", "high", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"Private key", "high", regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
	{"GitHub token", "high", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`)},
	{"Slack token", "high", regexp.MustCompile(`\bxox[abpors]-[A-Za-z0-9-]{10,}\b`)},
	{"Google API key", "medium", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"Stripe secret key", "high", regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{20,}\b`)},
	{"Generic secret assignment", "low", regexp.MustCompile(`(?i)["']?(api[_-]?key|secret|client[_-]?secret|access[_-]?token)["']?\s*[:=]\s*["'][A-Za-z0-9_\-/+=]{16,}["']`)},
}

// maxSecretScan bounds the part of a body searched for secrets. It is a
// variable so that tests need not search megabytes.
var maxSecretScan = 4 << 20

// findInHeaders returns the first match of re in a header value. Location is
// skipped: signed storage URLs carry an access key ID by design.
func findInHeaders(re *regexp.Regexp, names []string, h map[string][]string) (name, match string) {
	for _, name := range names {
		if strings.EqualFold(name, "Location") {
			continue
		}
		for _, v := range h[name] {
			if m := re.FindString(v); m != "" {
				return name, m
			}
		}
	}
	return "", ""
}

func checkSecrets(f *model.Flow) []model.Finding {
	body := f.Response.Body
	if len(body) > maxSecretScan {
		body = body[:maxSecretScan]
	}
	names := slices.Sorted(maps.Keys(f.Response.Headers))
	var out []model.Finding
	for _, p := range secretPatterns {
		where, evidence := "body", ""
		if m := p.re.Find(body); m != nil {
			evidence = redact(string(m))
		} else if name, m := findInHeaders(p.re, names, f.Response.Headers); m != "" {
			where, evidence = "headers", name+": "+redact(m)
		} else {
			continue
		}
		out = append(out, model.Finding{
			CheckID: "secret-exposure:" + p.name, Title: p.name + " exposed in response",
			Severity: model.Severity(p.sev), Confidence: model.ConfidenceTentative,
			Evidence:    evidence,
			Detail:      "A value matching the pattern of a " + p.name + " appears in the response " + where + ". Verify whether it is live and whether it belongs in client-side content.",
			Remediation: "Remove secrets from client-visible responses and rotate any exposed credential.",
		})
	}
	return out
}

// RedactSecrets shortens everything in text that checkSecrets would report.
func RedactSecrets(text string) string {
	for _, p := range secretPatterns {
		text = p.re.ReplaceAllStringFunc(text, redact)
	}
	return text
}

// redact keeps a recognisable prefix of a secret without storing it whole.
func redact(s string) string {
	if len(s) <= 10 {
		return s[:min(len(s), 4)] + "…"
	}
	return s[:8] + "…" + fmt.Sprintf(" (%d chars)", len(s))
}

var errorPatterns = []*regexp.Regexp{
	regexp.MustCompile(`Traceback \(most recent call last\)`),
	regexp.MustCompile(`(?m)^\s+at [a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)`),
	regexp.MustCompile(`(?i)<b>(Fatal error|Warning|Parse error)</b>:`),
	regexp.MustCompile(`System\.[A-Za-z.]+Exception:`),
	regexp.MustCompile(`goroutine \d+ \[running\]:`),
	regexp.MustCompile(`(?i)(SQLSTATE\[|ORA-\d{5}|You have an error in your SQL syntax|PG::SyntaxError|SQLite3::|psql: error)`),
	regexp.MustCompile(`(?i)Microsoft OLE DB Provider|ODBC (SQL Server )?Driver`),
}

func checkVerboseErrors(f *model.Flow) []model.Finding {
	b := f.Response.Body
	if len(b) > 2<<20 {
		b = b[:2<<20]
	}
	for _, re := range errorPatterns {
		if m := re.Find(b); m != nil {
			return []model.Finding{{
				Title: "Verbose error message", Severity: model.SeverityLow, Confidence: model.ConfidenceFirm,
				Evidence:    truncate(string(m), 160),
				Detail:      "The response contains a stack trace or database error, which can reveal internals and hint that input reaches a sensitive sink.",
				Remediation: "Return generic error pages and log details server-side.",
			}}
		}
	}
	return nil
}

var tokenish = regexp.MustCompile(`^[A-Za-z0-9_\-]{4,64}$`)

func checkReflection(f *model.Flow) []model.Finding {
	if !isHTML(f) {
		return nil
	}
	u, err := url.Parse(f.Request.URL)
	if err != nil {
		return nil
	}
	body := string(f.Response.Body)
	var reflected []string
	for name, vals := range u.Query() {
		for _, v := range vals {
			if tokenish.MatchString(v) && !isCommonWord(v) && strings.Contains(body, v) {
				reflected = append(reflected, name)
				break
			}
		}
	}
	if len(reflected) == 0 {
		return nil
	}
	slices.Sort(reflected)
	return []model.Finding{{
		Title: "Input reflected in HTML response", Severity: model.SeverityInfo, Confidence: model.ConfidenceTentative,
		Evidence:    "parameters: " + strings.Join(reflected, ", "),
		Detail:      "Query parameter values appear verbatim in the HTML. Reflection is not a vulnerability by itself but is where to check output encoding (send the request to Repeater).",
		Remediation: "Encode untrusted data for its output context.",
	}}
}

func isCommonWord(v string) bool {
	switch strings.ToLower(v) {
	case "true", "false", "null", "html", "json", "desc", "asc", "page", "list", "home", "none", "index":
		return true
	}
	return false
}

var sensitiveParams = regexp.MustCompile(`(?i)^(pass(word|wd)?|pwd|secret|token|access_token|api_?key|session(id)?|auth)$`)

func checkSensitiveURL(f *model.Flow) []model.Finding {
	u, err := url.Parse(f.Request.URL)
	if err != nil {
		return nil
	}
	var hits []string
	for name, v := range u.Query() {
		if sensitiveParams.MatchString(name) && len(v) > 0 && v[0] != "" {
			hits = append(hits, name)
		}
	}
	if len(hits) == 0 {
		return nil
	}
	slices.Sort(hits)
	return []model.Finding{{
		Title: "Sensitive data in URL", Severity: model.SeverityLow, Confidence: model.ConfidenceFirm,
		Evidence:    "query parameters: " + strings.Join(hits, ", "),
		Detail:      "Credentials or tokens in URLs end up in logs, browser history and Referer headers.",
		Remediation: "Send secrets in headers or request bodies.",
	}}
}

var versioned = regexp.MustCompile(`\d+\.\d+`)

func checkVersionDisclosure(f *model.Flow) []model.Finding {
	var ev []string
	for _, h := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"} {
		if v := header(f.Response, h); v != "" && versioned.MatchString(v) {
			ev = append(ev, h+": "+v)
		}
	}
	if len(ev) == 0 {
		return nil
	}
	return []model.Finding{{
		CheckID: "version-disclosure", URL: f.Scheme + "://" + f.Host + "/",
		Title: "Software version disclosed in headers", Severity: model.SeverityInfo, Confidence: model.ConfidenceCertain,
		Evidence:    strings.Join(ev, "; "),
		Detail:      "Exact versions help match the stack to known vulnerabilities (see recon / searchsploit).",
		Remediation: "Remove or genericise version banners.",
	}}
}

func checkCleartextAuth(f *model.Flow) []model.Finding {
	if f.Scheme != "http" {
		return nil
	}
	auth := header(f.Request, "Authorization")
	lower := strings.ToLower(auth)
	if strings.HasPrefix(lower, "basic ") || strings.HasPrefix(lower, "bearer ") {
		scheme := strings.SplitN(auth, " ", 2)[0]
		return []model.Finding{{
			Title: "Credentials sent over cleartext HTTP", Severity: model.SeverityMedium, Confidence: model.ConfidenceCertain,
			Evidence:    "Authorization: " + scheme + " … over http://",
			Detail:      "Anyone on the network path can read and replay these credentials.",
			Remediation: "Serve the application only over HTTPS and enable HSTS.",
		}}
	}
	return nil
}

func checkDirectoryListing(f *model.Flow) []model.Finding {
	if f.Response.StatusCode != 200 || !isHTML(f) {
		return nil
	}
	b := f.Response.Body
	if len(b) > 512<<10 {
		b = b[:512<<10]
	}
	s := string(b)
	if strings.Contains(s, "<title>Index of /") || strings.Contains(s, "Directory listing for /") {
		return []model.Finding{{
			Title: "Directory listing enabled", Severity: model.SeverityLow, Confidence: model.ConfidenceFirm,
			Evidence:    "page title indicates an auto-generated index",
			Detail:      "Directory indexes expose file names, backups and unlinked content.",
			Remediation: "Disable automatic directory indexes.",
		}}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return string(httpenc.TrimPartialRune([]byte(s[:n]))) + "…"
}
