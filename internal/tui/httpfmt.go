package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"charm.land/lipgloss/v2"
	"github.com/atotto/clipboard"

	"github.com/TsaH0/ouroboros/internal/curl"
	"github.com/TsaH0/ouroboros/internal/decode"
	"github.com/TsaH0/ouroboros/internal/httpenc"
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
		return stMuted.Render("—")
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

// Display limits. The preview is redrawn often, so it is much smaller than the
// viewer. Larger bodies can be opened in $EDITOR.
const (
	previewBodyLimit = 8 << 10
	viewerBodyLimit  = 256 << 10
	viewerHexLimit   = 64 << 10
	// prettyJSONLimit skips re-indenting bodies that would stall the UI.
	prettyJSONLimit = 1 << 20
)

// bodyOptions controls how a body is displayed.
type bodyOptions struct {
	pretty bool // indent JSON and decode structured formats
	limit  int  // bytes shown
}

var previewBody = bodyOptions{pretty: true, limit: previewBodyLimit}

// maybePrettyJSON formats JSON bodies with 2-space indentation when enabled.
func maybePrettyJSON(data []byte, headers map[string][]string, pretty bool) ([]byte, bool) {
	trimmed := bytes.TrimSpace(data)
	if !pretty || len(trimmed) == 0 || len(trimmed) > prettyJSONLimit {
		return data, false
	}
	ct := strings.ToLower(headerGet(headers, "content-type"))
	if !strings.Contains(ct, "json") && trimmed[0] != '{' && trimmed[0] != '[' {
		return data, false
	}
	var out bytes.Buffer
	if err := json.Indent(&out, trimmed, "", "  "); err != nil {
		return data, false
	}
	return out.Bytes(), true
}

// renderBody renders a body that may be binary, compressed or very long. It
// decompresses what it can and never emits control bytes that corrupt the terminal.
func renderBody(data []byte, headers map[string][]string, label string, opts bodyOptions) string {
	if len(data) == 0 {
		return stMuted.Render("(" + label + ": empty)")
	}
	prefix := ""
	if dec, complete, err := httpenc.Decode(headers, data, prettyJSONLimit); err == nil {
		enc := sanitizeForTUI(headerGet(headers, "content-encoding"))
		note := fmt.Sprintf("[decompressed %s %d bytes]", enc, len(dec))
		if !complete {
			note = fmt.Sprintf("[decompressed %s: first %d bytes, truncated]", enc, len(dec))
		}
		prefix, data = stMuted.Render(note)+"\n", dec
	}
	if v, ok := decode.Body(headers, data); ok && opts.pretty {
		prefix += stMuted.Render("["+sanitizeForTUI(v.Kind)+"]") + "\n"
		data = []byte(v.Text)
	} else if pretty, ok := maybePrettyJSON(data, headers, opts.pretty); ok {
		data = pretty
	}
	shown, cut := clip(data, opts.limit)
	if isBinary(shown) || !utf8.Valid(trimPartialRune(shown, cut)) {
		ct := sanitizeForTUI(headerGet(headers, "content-type"))
		if ct != "" {
			ct = " (" + ct + ")"
		}
		return prefix + stWarn.Render(fmt.Sprintf("[%s: %d bytes binary%s — hex preview]", label, len(data), ct)) +
			"\n" + hexDump(shown, 16, opts.limit) + clipNote(cut, opts.limit)
	}
	return prefix + sanitizeForTUI(string(trimPartialRune(shown, cut))) + clipNote(cut, opts.limit)
}

// clip returns at most limit bytes of data and whether any were left out.
func clip(data []byte, limit int) ([]byte, bool) {
	if len(data) <= limit {
		return data, false
	}
	return data[:limit], true
}

// trimPartialRune removes a UTF-8 character that cutting data split.
func trimPartialRune(data []byte, cut bool) []byte {
	if !cut {
		return data
	}
	return httpenc.TrimPartialRune(data)
}

func clipNote(cut bool, limit int) string {
	if !cut {
		return ""
	}
	return stMuted.Render(fmt.Sprintf("\n... truncated to the first %s", formatByteSize(limit)))
}

func headerGet(headers map[string][]string, key string) string {
	for k, vals := range headers {
		if strings.EqualFold(k, key) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func isBinary(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return true
	}
	sample, _ := clip(data, 512)
	nonPrint := 0
	for _, b := range sample {
		if b < 32 && b != '\t' && b != '\n' && b != '\r' {
			nonPrint++
		}
		if b == 0xFF || b == 0xFE {
			return true
		}
	}
	return nonPrint > len(sample)/10
}

// sanitizeForTUI replaces control characters (except tab and newline) and
// text direction marks with '·', so text from the network can neither drive
// the terminal nor disguise itself.
func sanitizeForTUI(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		if r != '\t' && r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) {
			return '·'
		}
		return r
	}, s)
}

// hexDump formats up to limit bytes as offset, hex and ASCII columns.
func hexDump(data []byte, cols, limit int) string {
	data, _ = clip(data, limit)
	var b strings.Builder
	for off := 0; off < len(data); off += cols {
		row := data[off:min(off+cols, len(data))]
		fmt.Fprintf(&b, "%04x: ", off)
		for _, c := range row {
			fmt.Fprintf(&b, "%02x ", c)
		}
		b.WriteString(strings.Repeat("   ", cols-len(row)) + "|")
		for _, c := range row {
			if c < 32 || c > 126 {
				c = '.'
			}
			b.WriteByte(c)
		}
		b.WriteString("|\n")
	}
	return b.String()
}

// renderRequestBlock renders a styled HTTP request section.
func renderRequestBlock(req *model.Message, opts bodyOptions) string {
	if req == nil {
		return stMuted.Render("(no request)")
	}
	var b strings.Builder
	ver := req.HTTPVersion
	if ver == "" {
		ver = "HTTP/1.1"
	}
	b.WriteString(renderMethodBadge(req.Method) + " " +
		lipgloss.NewStyle().Bold(true).Render(sanitizeForTUI(req.URL)) + " " +
		stMuted.Render(sanitizeForTUI(ver)) + "\n")
	writeStyledHeaders(&b, req.Headers)
	if v, ok := decode.GraphQLURL(req.URL); ok && opts.pretty {
		text, cut := clip([]byte(v.Text), opts.limit)
		b.WriteString("\n" + stMuted.Render("["+sanitizeForTUI(v.Kind)+" in the URL]") + "\n" +
			sanitizeForTUI(string(trimPartialRune(text, cut))) + clipNote(cut, opts.limit) + "\n")
	}
	if len(req.Body) > 0 {
		b.WriteString("\n" + renderBody(req.Body, req.Headers, "Request Body", opts) + "\n")
	}
	return b.String()
}

// renderResponseBlock renders a styled HTTP response section.
func renderResponseBlock(resp *model.Message, opts bodyOptions) string {
	if resp == nil {
		return stMuted.Render("(no response)")
	}
	var b strings.Builder
	ver := resp.HTTPVersion
	if ver == "" {
		ver = "HTTP/1.1"
	}
	b.WriteString(stMuted.Render(sanitizeForTUI(ver)) + " " +
		renderStatusBadge(resp.StatusCode) + "\n")
	writeStyledHeaders(&b, resp.Headers)
	if len(resp.Body) > 0 {
		b.WriteString("\n" + renderBody(resp.Body, resp.Headers, "Response Body", opts) + "\n")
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
	target := rawURL
	if u, err := url.Parse(target); err != nil || u.Scheme == "" {
		if scheme == "" {
			scheme = "https"
		}
		target = scheme + "://" + host + target
	}
	cmd, bodyOmitted := curl.Command(curl.Request{Method: method, URL: target, Headers: headers, Body: body}, nil)
	if bodyOmitted {
		cmd += " # binary request body left out"
	}
	return cmd
}

// copyCurlNote copies curl to the clipboard and returns the message to show.
func copyCurlNote(curl string) string {
	if curl == "" {
		return "Nothing to copy"
	}
	if err := copyToClipboard(curl); err != nil {
		return "Clipboard unavailable in this terminal"
	}
	return "✓ Copied cURL"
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
