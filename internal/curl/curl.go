// Package curl renders captured requests as POSIX-shell-safe curl commands
// that send what the client sent.
package curl

import (
	"bytes"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// Request is the request to render. URL must be absolute.
type Request struct {
	Method  string
	URL     string
	Headers map[string][]string
	Body    []byte
}

// recomputed lists headers that curl sets itself or that only concerned the
// connection to the proxy.
var recomputed = map[string]bool{"content-length": true, "connection": true, "transfer-encoding": true,
	"proxy-connection": true, "proxy-authorization": true}

// Command returns the command line. headerArg, when not nil, may replace the
// already quoted -H argument for the i-th value of a header; "" keeps the
// default. bodyOmitted reports a binary body, which a shell word cannot hold.
func Command(r Request, headerArg func(name string, i int) string) (cmd string, bodyOmitted bool) {
	parts := []string{"curl", "-sS", "-i"}
	switch {
	case r.Method == "":
		parts = append(parts, "-X", "'GET'")
	case r.Method == "HEAD" && len(r.Body) == 0:
		parts = append(parts, "--head") // with -X HEAD curl waits for a body
	default:
		parts = append(parts, "-X", Quote(r.Method))
	}
	parts = append(parts, Quote(r.URL))
	path, _, _ := strings.Cut(r.URL, "?")
	if strings.Contains(path, "/.") {
		parts = append(parts, "--path-as-is") // or curl resolves ../ itself
	}
	if strings.ContainsAny(r.URL, "[]{}") {
		parts = append(parts, "--globoff") // or curl expands them as ranges
	}

	urlHost := ""
	if u, err := url.Parse(r.URL); err == nil {
		urlHost = u.Host
	}
	names := make([]string, 0, len(r.Headers))
	hasType := false
	for k := range r.Headers {
		names = append(names, k)
		hasType = hasType || strings.EqualFold(k, "Content-Type")
	}
	slices.Sort(names)
	for _, k := range names {
		lower := strings.ToLower(k)
		if recomputed[lower] {
			continue
		}
		for i, v := range r.Headers[k] {
			if lower == "host" && strings.EqualFold(v, urlHost) {
				continue
			}
			arg := ""
			if headerArg != nil {
				arg = headerArg(k, i)
			}
			switch {
			case arg != "":
			case v == "":
				arg = Quote(k + ";") // "Name:" would remove the header
			default:
				arg = Quote(k + ": " + v)
			}
			parts = append(parts, "-H", arg)
			if lower == "accept-encoding" && v != "" && !strings.EqualFold(v, "identity") {
				parts = append(parts, "--compressed")
			}
		}
	}
	if len(r.Body) > 0 {
		if !utf8.Valid(r.Body) || bytes.IndexByte(r.Body, 0) >= 0 {
			return strings.Join(parts, " "), true
		}
		if !hasType {
			parts = append(parts, "-H", "'Content-Type:'") // no default of curl's
		}
		parts = append(parts, "--data-raw", Quote(string(r.Body)))
	}
	return strings.Join(parts, " "), false
}

// Quote wraps s in single quotes, safe for any POSIX shell.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
