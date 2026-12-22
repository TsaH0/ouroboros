package report

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/TsaH0/ouroboros/internal/audit"
)

const redacted = "REDACTED"

var (
	privateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	cookieLine = regexp.MustCompile(`(?i)\b(set-cookie|cookie)(\s*:\s*)([^\r\n]+)`)
	authLine   = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*:\s*(?:(?:basic|bearer|digest|negotiate|ntlm|token)\s+)?)[^\r\n]+`)
	authValue  = regexp.MustCompile(`(?i)\b(basic|bearer)(\s+)([\w.~+/=-]{8,})`)
	assignment = regexp.MustCompile(`(?i)(["']?[\w-]*(?:token|secret|passw(?:or)?d|pwd|api[_-]?key|session[_-]?id|credential)[\w-]*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s"'&;,]+)`)
	jwt        = regexp.MustCompile(`\beyJ[\w-]{6,}\.[\w-]+(?:\.[\w-]*)?`)
	urlInText  = regexp.MustCompile("(?i)\\bhttps?://[^\\s\"'<>`]+")

	secretName = regexp.MustCompile(`(?i)token|secret|passw|pwd|api[_-]?key|session|credential|signature|jwt|otp|^x-amz-|^(auth|code|key|sid|sig|state)$`)
	opaque     = regexp.MustCompile(`^[\w+/=-]{32,}$`)
	uuid       = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// Redact removes credentials from text that quotes traffic. It works by
// pattern, so it errs on the side of removing too much, and still cannot know
// a password that is named and shaped like ordinary text.
func Redact(text string) string {
	text = privateKey.ReplaceAllString(text, redacted+" PRIVATE KEY")
	text = cookieLine.ReplaceAllStringFunc(text, func(m string) string {
		p := cookieLine.FindStringSubmatch(m)
		if strings.EqualFold(p[1], "set-cookie") {
			return p[1] + p[2] + audit.RedactCookie(p[3])
		}
		pairs := strings.Split(p[3], ";")
		for i := range pairs {
			pairs[i] = audit.RedactCookie(pairs[i])
		}
		return p[1] + p[2] + strings.Join(pairs, ";")
	})
	text = authLine.ReplaceAllString(text, "${1}"+redacted)
	text = authValue.ReplaceAllStringFunc(text, func(m string) string {
		p := authValue.FindStringSubmatch(m)
		if !looksEncoded(p[3]) { // "basic authentication"
			return m
		}
		return p[1] + p[2] + redacted
	})
	text = assignment.ReplaceAllString(text, "${1}"+redacted)
	text = jwt.ReplaceAllString(text, redacted)
	text = audit.RedactSecrets(text)
	return urlInText.ReplaceAllStringFunc(text, RedactURL)
}

func looksEncoded(s string) bool {
	return strings.ContainsAny(s, "0123456789=") ||
		strings.ContainsFunc(s[1:], unicode.IsUpper) && strings.ContainsFunc(s, unicode.IsLower)
}

// RedactURL removes user info, and parameters and path segments that carry
// credentials. Everything else stays, so that the request can be found again.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		if urlInText.MatchString(raw) {
			return "(unreadable URL)" // Redact would call this function again
		}
		return Redact(raw)
	}
	var b strings.Builder
	b.WriteString(u.Scheme + "://" + u.Host)
	for i, seg := range strings.Split(u.EscapedPath(), "/") {
		if i > 0 {
			b.WriteByte('/')
		}
		if plain, err := url.PathUnescape(seg); err == nil && looksSecret(plain) {
			seg = redacted
		}
		b.WriteString(assignment.ReplaceAllString(seg, "${1}"+redacted)) // ;jsessionid=…
	}
	if u.RawQuery != "" {
		b.WriteString("?" + redactParams(u.RawQuery))
	}
	if u.Fragment != "" {
		b.WriteString("#" + redactParams(u.EscapedFragment()))
	}
	return b.String()
}

func redactParams(raw string) string {
	parts := strings.Split(raw, "&")
	for i, p := range parts {
		name, value, named := strings.Cut(p, "=")
		plain, err := url.QueryUnescape(name)
		if err != nil {
			plain = name
		}
		if !named {
			if looksSecret(plain) {
				parts[i] = redacted
			}
			continue
		}
		v, err := url.QueryUnescape(value)
		if value != "" && (err != nil || secretName.MatchString(plain) || looksSecret(v)) {
			parts[i] = name + "=" + redacted
		} else if strings.Contains(v, "://") { // ?next=https://…?token=…
			parts[i] = name + "=" + url.QueryEscape(Redact(v))
		}
	}
	return strings.Join(parts, "&")
}

// looksSecret reports whether a value is shaped like a token.
func looksSecret(v string) bool {
	if jwt.MatchString(v) || audit.RedactSecrets(v) != v {
		return true
	}
	return opaque.MatchString(v) && !uuid.MatchString(v) &&
		strings.ContainsAny(v, "0123456789") && strings.ContainsFunc(v, unicode.IsLetter)
}

// Line redacts text and puts it on one line without control characters.
func Line(text string) string { return strings.Join(strings.Fields(clean(Redact(text))), " ") }

// clean replaces characters that could change how the text around them is
// shown.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
}
