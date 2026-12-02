package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"charm.land/lipgloss/v2"
	"github.com/atotto/clipboard"

	"github.com/TsaH0/ouroboros/internal/model"
)

// formatByteSize renders a human-friendly byte count (e.g. 420B, 1.4K, 2.1M).
func formatByteSize(n int) string {
	switch {
	case n <= 0:
		return "0B"
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fK", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1fM", float64(n)/(1024*1024))
	}
}

// methodColor maps HTTP methods to distinct Burp/Caido-inspired colors.
func methodColor(method string) string {
	switch strings.ToUpper(method) {
	case "GET":
		return colGreen
	case "POST":
		return colYellow
	case "PUT", "PATCH":
		return colAccent
	case "DELETE":
		return colRed
	case "OPTIONS", "HEAD":
		return colMuted
	default:
		return "255"
	}
}

func renderMethodBadge(method string) string {
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(methodColor(method))).Render(sanitizeForTUI(method))
}

func renderStatusBadge(code int) string {
	if code <= 0 {
		return lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("—")
	}
	text := http.StatusText(code)
	label := fmt.Sprintf("%d", code)
	if text != "" {
		label = fmt.Sprintf("%d %s", code, text)
	}
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(statusColor(code))).Render(label)
}

// writeStyledHeaders renders HTTP headers with cyan header names and sanitized values.
func writeStyledHeaders(b *strings.Builder, h map[string][]string) {
	nameStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colAccent))
	for _, k := range sortedHeaderNames(h) {
		for _, v := range h[k] {
			b.WriteString(nameStyle.Render(sanitizeForTUI(k)))
			b.WriteString(": ")
			b.WriteString(sanitizeForTUI(v))
			b.WriteByte('\n')
		}
	}
}

// maybePrettyJSON formats JSON bodies with 2-space indentation when enabled.
func maybePrettyJSON(data []byte, headers map[string][]string, pretty bool) ([]byte, bool) {
	if !pretty || len(data) == 0 {
		return data, false
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return data, false
	}
	ct := strings.ToLower(headerGet(headers, "content-type"))
	looksJSON := strings.Contains(ct, "json") || trimmed[0] == '{' || trimmed[0] == '['
	if !looksJSON {
		return data, false
	}
	var out bytes.Buffer
	if err := json.Indent(&out, trimmed, "", "  "); err != nil {
		return data, false
	}
	return out.Bytes(), true
}

// renderFormattedBody renders a request/response body with optional gzip decompression
// and JSON pretty-printing while sanitizing all control bytes.
func renderFormattedBody(data []byte, headers map[string][]string, label string, prettyJSON bool) string {
	if len(data) == 0 {
		return lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("(" + label + ": empty)")
	}
	notePrefix := ""
	payload := data
	if enc := strings.ToLower(headerGet(headers, "content-encoding")); strings.Contains(enc, "gzip") {
		if dec, err := tryGzip(data); err == nil {
			note := fmt.Sprintf("[decompressed gzip %d bytes]", len(dec))
			if len(dec) > gzipPreviewLimit {
				dec = dec[:gzipPreviewLimit]
				note = fmt.Sprintf("[decompressed gzip: first %d bytes, truncated]", gzipPreviewLimit)
			}
			notePrefix = lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(note) + "\n"
			payload = dec
		}
	}
	if pretty, ok := maybePrettyJSON(payload, headers, prettyJSON); ok {
		payload = pretty
	}
	return notePrefix + renderBodyInner(payload, headers, label)
}

// renderRequestBlock renders a styled HTTP request section.
func renderRequestBlock(req *model.Message, prettyJSON bool) string {
	if req == nil {
		return lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("(no request)")
	}
	var b strings.Builder
	ver := req.HTTPVersion
	if ver == "" {
		ver = "HTTP/1.1"
	}
	b.WriteString(renderMethodBadge(req.Method) + " " +
		lipgloss.NewStyle().Bold(true).Render(sanitizeForTUI(req.URL)) + " " +
		lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(sanitizeForTUI(ver)) + "\n")
	writeStyledHeaders(&b, req.Headers)
	if len(req.Body) > 0 {
		b.WriteString("\n" + renderFormattedBody(req.Body, req.Headers, "Request Body", prettyJSON) + "\n")
	}
	return b.String()
}

// renderResponseBlock renders a styled HTTP response section.
func renderResponseBlock(resp *model.Message, prettyJSON bool) string {
	if resp == nil {
		return lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("(no response)")
	}
	var b strings.Builder
	ver := resp.HTTPVersion
	if ver == "" {
		ver = "HTTP/1.1"
	}
	b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(sanitizeForTUI(ver)) + " " +
		renderStatusBadge(resp.StatusCode) + "\n")
	writeStyledHeaders(&b, resp.Headers)
	if len(resp.Body) > 0 {
		b.WriteString("\n" + renderFormattedBody(resp.Body, resp.Headers, "Response Body", prettyJSON) + "\n")
	}
	return b.String()
}

// buildCurlFromFlow constructs a POSIX-shell-safe curl command for quick replay.
func buildCurlFromFlow(flow *model.Flow) string {
	if flow == nil || flow.Request == nil {
		return ""
	}
	return buildCurlFromParts(flow.Request.Method, flow.Request.URL, flow.Scheme, flow.Host, flow.Request.Headers, flow.Request.Body)
}

func buildCurlFromParts(method, rawURL, scheme, host string, headers map[string][]string, body []byte) string {
	if method == "" {
		method = "GET"
	}
	target := rawURL
	if u, err := url.Parse(target); err != nil || u.Scheme == "" {
		if scheme == "" {
			scheme = "https"
		}
		target = scheme + "://" + host + target
	}
	quote := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	parts := []string{"curl", "-sS", "-i", "-X", quote(method), quote(target)}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "connection" || lk == "proxy-connection" {
			continue
		}
		for _, v := range headers[k] {
			parts = append(parts, "-H", quote(k+": "+v))
		}
	}
	if len(body) > 0 && utf8.Valid(body) {
		parts = append(parts, "--data-raw", quote(string(body)))
	}
	return strings.Join(parts, " ")
}

func copyToClipboard(text string) error {
	return clipboard.WriteAll(text)
}

// compactPath extracts path + query from a full URL for concise table display.
func compactPath(rawURL string) string {
	if rawURL == "" {
		return "/"
	}
	if strings.HasPrefix(rawURL, "http://") || strings.HasPrefix(rawURL, "https://") {
		if u, err := url.Parse(rawURL); err == nil {
			p := u.EscapedPath()
			if p == "" {
				p = "/"
			}
			if u.RawQuery != "" {
				p += "?" + u.RawQuery
			}
			return p
		}
	}
	return rawURL
}
