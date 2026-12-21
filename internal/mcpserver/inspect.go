package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/TsaH0/ouroboros/internal/curl"
	"github.com/TsaH0/ouroboros/internal/httpenc"
)

// sensitiveHeaders carry credentials. They are redacted unless the caller
// explicitly opts in, so session tokens are not copied into model context
// (and from there into provider logs) by default.
var sensitiveHeaders = map[string]bool{
	"authorization":        true,
	"proxy-authorization":  true,
	"cookie":               true,
	"set-cookie":           true,
	"x-api-key":            true,
	"api-key":              true,
	"x-auth-token":         true,
	"x-access-token":       true,
	"x-csrf-token":         true,
	"x-xsrf-token":         true,
	"x-amz-security-token": true,
}

// sensitiveWords mark further headers whose names say they carry a secret,
// such as X-Vault-Token or Ocp-Apim-Subscription-Key.
var sensitiveWords = []string{"token", "secret", "password", "api-key", "apikey", "session-id", "sessionid", "subscription-key"}

func isSensitiveHeader(name string) bool {
	name = strings.ToLower(name)
	return sensitiveHeaders[name] || slices.ContainsFunc(sensitiveWords, func(w string) bool { return strings.Contains(name, w) })
}

// authSchemes are the authentication schemes shown in front of a redacted
// credential. Any other first word may itself be part of the secret.
var authSchemes = map[string]bool{"basic": true, "bearer": true, "digest": true, "negotiate": true, "ntlm": true,
	"token": true, "hawk": true, "apikey": true, "aws4-hmac-sha256": true}

func redactHeaders(h map[string][]string, include bool) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, vs := range h {
		if include || !isSensitiveHeader(k) {
			out[k] = vs
			continue
		}
		red := make([]string, len(vs))
		for i, v := range vs {
			red[i] = redacted(v)
		}
		out[k] = red
	}
	return out
}

func redacted(v string) string {
	// Keep the auth scheme (e.g. "Bearer") — it is useful and not secret.
	if scheme, _, ok := strings.Cut(v, " "); ok && authSchemes[strings.ToLower(scheme)] {
		return fmt.Sprintf("%s <redacted %d chars>", scheme, len(v)-len(scheme)-1)
	}
	return fmt.Sprintf("<redacted %d chars>", len(v))
}

// BodyView is a bounded, encoding-aware slice of a message body.
type BodyView struct {
	Size      int    `json:"size" jsonschema:"total body size in bytes"`
	Offset    int    `json:"offset"`
	Returned  int    `json:"returned" jsonschema:"bytes included in content"`
	Truncated bool   `json:"truncated" jsonschema:"true when more bytes follow; page with offset"`
	Encoding  string `json:"encoding" jsonschema:"utf-8 or base64 (binary bodies)"`
	// DecodedFrom is the Content-Encoding that was undone.
	DecodedFrom string `json:"decoded_from,omitempty" jsonschema:"content encoding of the body on the wire; content, size and offsets refer to the decompressed body"`
	Content     string `json:"content"`
}

// maxDecodedBody bounds what a compressed body is inflated to.
const maxDecodedBody = 32 << 20

// viewMessageBody is viewBody on the decompressed form of a body.
func viewMessageBody(headers map[string][]string, b []byte, offset, maxBytes int) BodyView {
	out, _, err := httpenc.Decode(headers, b, maxDecodedBody)
	if err != nil {
		return viewBody(b, offset, maxBytes)
	}
	v := viewBody(out, offset, maxBytes)
	v.DecodedFrom = headerValue(headers, "Content-Encoding")
	return v
}

func viewBody(b []byte, offset, maxBytes int) BodyView {
	maxBytes = clampBodyBytes(maxBytes)
	offset = min(max(offset, 0), len(b))
	end := min(offset+maxBytes, len(b))
	chunk := b[offset:end]
	// Don't split a UTF-8 sequence at the cut point.
	if end < len(b) && utf8.Valid(b) {
		for len(chunk) > 0 && !utf8.Valid(chunk) {
			chunk = chunk[:len(chunk)-1]
		}
	}
	v := BodyView{Size: len(b), Offset: offset, Returned: len(chunk), Truncated: offset+len(chunk) < len(b)}
	if utf8.Valid(chunk) {
		v.Encoding, v.Content = "utf-8", string(chunk)
	} else {
		v.Encoding, v.Content = "base64", base64.StdEncoding.EncodeToString(chunk)
	}
	return v
}

// MessageView is one side of an HTTP exchange.
type MessageView struct {
	Version string              `json:"version,omitempty"`
	Headers map[string][]string `json:"headers"`
	Body    *BodyView           `json:"body,omitempty"`
}

// FlowDetail is the full layer-4 view of a flow.
type FlowDetail struct {
	ID         string       `json:"id"`
	Method     string       `json:"method"`
	URL        string       `json:"url"`
	Host       string       `json:"host"`
	Scheme     string       `json:"scheme"`
	Status     int          `json:"status"`
	Scope      string       `json:"scope"`
	State      string       `json:"state"`
	Error      string       `json:"error,omitempty"`
	DurationMS int64        `json:"duration_ms"`
	CapturedAt string       `json:"captured_at"`
	Tags       []string     `json:"tags,omitempty"`
	Notes      string       `json:"notes,omitempty"`
	Request    MessageView  `json:"request"`
	Response   *MessageView `json:"response,omitempty"`
	Redacted   bool         `json:"credentials_redacted"`
}

// FlowDetail loads one flow with bounded bodies.
func (d *DB) FlowDetail(ctx context.Context, id string, includeBodies bool, maxBytes int, includeCredentials bool) (*FlowDetail, error) {
	f, err := d.loadFlow(ctx, id)
	if err != nil {
		return nil, err
	}
	out := &FlowDetail{
		ID: f.ID, Method: f.Method, URL: f.URL, Host: f.Host, Scheme: f.Scheme, Status: f.Status,
		Scope: f.Scope, State: f.State, Error: f.Error, DurationMS: f.DurationMS, CapturedAt: f.StartTime,
		Tags: f.Tags, Notes: f.Notes, Redacted: !includeCredentials,
		Request: MessageView{Version: f.ReqVersion, Headers: redactHeaders(f.ReqHeaders, includeCredentials)},
	}
	if includeBodies {
		b := viewMessageBody(f.ReqHeaders, f.ReqBody, 0, maxBytes)
		out.Request.Body = &b
	}
	if f.Status != 0 || len(f.RespHeaders) > 0 {
		out.Response = &MessageView{Version: f.RespVersion, Headers: redactHeaders(f.RespHeaders, includeCredentials)}
		if includeBodies {
			b := viewMessageBody(f.RespHeaders, f.RespBody, 0, maxBytes)
			out.Response.Body = &b
		}
	}
	return out, nil
}

// FlowBody pages through one body of a flow.
func (d *DB) FlowBody(ctx context.Context, id, part string, offset, maxBytes int) (string, BodyView, error) {
	f, err := d.loadFlow(ctx, id)
	if err != nil {
		return "", BodyView{}, err
	}
	switch part {
	case "", "response", "resp":
		return f.ID, viewMessageBody(f.RespHeaders, f.RespBody, offset, maxBytes), nil
	case "request", "req":
		return f.ID, viewMessageBody(f.ReqHeaders, f.ReqBody, offset, maxBytes), nil
	default:
		return "", BodyView{}, fmt.Errorf("part must be request or response, got %q", part)
	}
}

// CurlExport is a reproducible curl command for a captured request.
type CurlExport struct {
	FlowID   string   `json:"flow_id"`
	Command  string   `json:"command"`
	Redacted bool     `json:"credentials_redacted" jsonschema:"true when credential headers were replaced by $OUROBOROS_* shell variables"`
	EnvVars  []string `json:"env_vars,omitempty" jsonschema:"shell variables the command expects when redacted"`
	Warnings []string `json:"warnings,omitempty"`
}

// Curl builds a POSIX-shell-safe curl command for the flow's request.
func (d *DB) Curl(ctx context.Context, id string, includeCredentials bool) (*CurlExport, error) {
	f, err := d.loadFlow(ctx, id)
	if err != nil {
		return nil, err
	}
	return buildCurl(f, includeCredentials), nil
}

func buildCurl(f *rawFlow, includeCredentials bool) *CurlExport {
	out := &CurlExport{FlowID: f.ID, Redacted: !includeCredentials}
	target := f.URL
	if u, err := url.Parse(target); err != nil || u.Scheme == "" {
		scheme := f.Scheme
		if scheme == "" {
			scheme = "https"
		}
		target = scheme + "://" + f.Host + target
	}
	cmd, bodyOmitted := curl.Command(curl.Request{Method: f.Method, URL: target, Headers: f.ReqHeaders, Body: f.ReqBody},
		func(name string, i int) string {
			if includeCredentials || !isSensitiveHeader(name) {
				return ""
			}
			// Double quotes let the shell expand the variable; its name is
			// derived from a header name so it is [A-Z0-9_] only.
			env := envVarName(name, i)
			out.EnvVars = append(out.EnvVars, env)
			return fmt.Sprintf(`"%s: ${%s}"`, sanitizeHeaderName(name), env)
		})
	if bodyOmitted {
		out.Warnings = append(out.Warnings, fmt.Sprintf("request body is %d bytes of binary data and was omitted; fetch it with get_flow_body", len(f.ReqBody)))
	}
	out.Command = cmd
	return out
}

func envVarName(header string, idx int) string {
	var b strings.Builder
	b.WriteString("OUROBOROS_")
	for _, r := range strings.ToUpper(header) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if idx > 0 {
		fmt.Fprintf(&b, "_%d", idx+1)
	}
	return b.String()
}

func sanitizeHeaderName(h string) string {
	var b strings.Builder
	for _, r := range h {
		if r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HeaderDiff lists header differences between two messages.
type HeaderDiff struct {
	OnlyInA []string             `json:"only_in_a"`
	OnlyInB []string             `json:"only_in_b"`
	Changed map[string][2]string `json:"changed" jsonschema:"header name to [value in A, value in B]"`
}

// BodyDiff compares two bodies without returning them wholesale.
type BodyDiff struct {
	SizeA           int    `json:"size_a"`
	SizeB           int    `json:"size_b"`
	Equal           bool   `json:"equal"`
	SHA256A         string `json:"sha256_a"`
	SHA256B         string `json:"sha256_b"`
	FirstDiffOffset int    `json:"first_diff_offset" jsonschema:"-1 when equal"`
	ContextA        string `json:"context_a,omitempty" jsonschema:"text around the first difference in A"`
	ContextB        string `json:"context_b,omitempty" jsonschema:"text around the first difference in B"`
}

// FlowComparison is a structured diff of two flows, the core of proving
// IDOR/authz bugs (same request, different identity) and WAF behaviour.
type FlowComparison struct {
	FlowA           string     `json:"flow_a"`
	FlowB           string     `json:"flow_b"`
	SameEndpoint    bool       `json:"same_endpoint"`
	MethodA         string     `json:"method_a"`
	MethodB         string     `json:"method_b"`
	URLA            string     `json:"url_a"`
	URLB            string     `json:"url_b"`
	StatusA         int        `json:"status_a"`
	StatusB         int        `json:"status_b"`
	DurationMSA     int64      `json:"duration_ms_a"`
	DurationMSB     int64      `json:"duration_ms_b"`
	DurationDeltaMS int64      `json:"duration_delta_ms"`
	RequestHeaders  HeaderDiff `json:"request_headers"`
	ResponseHeaders HeaderDiff `json:"response_headers"`
	RequestBody     BodyDiff   `json:"request_body"`
	ResponseBody    BodyDiff   `json:"response_body"`
	Redacted        bool       `json:"credentials_redacted"`
}

// CompareFlows diffs two flows.
func (d *DB) CompareFlows(ctx context.Context, idA, idB string, includeCredentials bool) (*FlowComparison, error) {
	a, err := d.loadFlow(ctx, idA)
	if err != nil {
		return nil, err
	}
	b, err := d.loadFlow(ctx, idB)
	if err != nil {
		return nil, err
	}
	return &FlowComparison{
		FlowA: a.ID, FlowB: b.ID,
		SameEndpoint: a.Method == b.Method && stripQuery(a.URL) == stripQuery(b.URL),
		MethodA:      a.Method, MethodB: b.Method, URLA: a.URL, URLB: b.URL,
		StatusA: a.Status, StatusB: b.Status,
		DurationMSA: a.DurationMS, DurationMSB: b.DurationMS, DurationDeltaMS: b.DurationMS - a.DurationMS,
		RequestHeaders:  diffHeaders(a.ReqHeaders, b.ReqHeaders, includeCredentials),
		ResponseHeaders: diffHeaders(a.RespHeaders, b.RespHeaders, includeCredentials),
		RequestBody:     diffBodies(httpenc.Text(a.ReqHeaders, a.ReqBody, maxDecodedBody), httpenc.Text(b.ReqHeaders, b.ReqBody, maxDecodedBody)),
		ResponseBody:    diffBodies(httpenc.Text(a.RespHeaders, a.RespBody, maxDecodedBody), httpenc.Text(b.RespHeaders, b.RespBody, maxDecodedBody)),
		Redacted:        !includeCredentials,
	}, nil
}

func stripQuery(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

func diffHeaders(a, b map[string][]string, includeCredentials bool) HeaderDiff {
	norm := func(h map[string][]string) map[string]string {
		m := make(map[string]string, len(h))
		for k, vs := range h {
			m[strings.ToLower(k)] = strings.Join(vs, ", ")
		}
		return m
	}
	na, nb := norm(a), norm(b)
	d := HeaderDiff{OnlyInA: []string{}, OnlyInB: []string{}, Changed: map[string][2]string{}}
	for k, va := range na {
		vb, ok := nb[k]
		switch {
		case !ok:
			d.OnlyInA = append(d.OnlyInA, k)
		case va != vb:
			if !includeCredentials && isSensitiveHeader(k) {
				va, vb = redacted(va), redacted(vb)
			}
			d.Changed[k] = [2]string{va, vb}
		}
	}
	for k := range nb {
		if _, ok := na[k]; !ok {
			d.OnlyInB = append(d.OnlyInB, k)
		}
	}
	sort.Strings(d.OnlyInA)
	sort.Strings(d.OnlyInB)
	return d
}

const diffContext = 120

func diffBodies(a, b []byte) BodyDiff {
	ha, hb := sha256.Sum256(a), sha256.Sum256(b)
	d := BodyDiff{SizeA: len(a), SizeB: len(b), SHA256A: hex.EncodeToString(ha[:]), SHA256B: hex.EncodeToString(hb[:]), FirstDiffOffset: -1}
	d.Equal = ha == hb
	if d.Equal {
		return d
	}
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	d.FirstDiffOffset = i
	d.ContextA = window(a, i)
	d.ContextB = window(b, i)
	return d
}

func window(b []byte, at int) string {
	lo := max(at-diffContext/2, 0)
	hi := min(at+diffContext/2, len(b))
	if lo >= hi {
		return ""
	}
	return strings.ToValidUTF8(string(b[lo:hi]), "�")
}
