package model

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TsaH0/ouroboros/internal/httpenc"
)

// ScopeStatus indicates whether a flow's target is within the authorized scope.
type ScopeStatus string

const (
	ScopeInScope    ScopeStatus = "in_scope"
	ScopeOutOfScope ScopeStatus = "out_of_scope"
	ScopeUnknown    ScopeStatus = "unknown"
)

// FlowState represents the lifecycle state of an intercepted flow.
type FlowState string

const (
	FlowPending     FlowState = "pending"
	FlowIntercepted FlowState = "intercepted"
	FlowCompleted   FlowState = "completed"
	FlowDropped     FlowState = "dropped"
	FlowFailed      FlowState = "failed"
)

// Source records which tool produced a flow. History shows proxy traffic;
// the Logger shows every source.
type Source string

const (
	SourceProxy     Source = "proxy"
	SourceRepeater  Source = "repeater"
	SourceIntruder  Source = "intruder"
	SourceScanner   Source = "scanner"
	SourceExtension Source = "extension"
	SourceRecon     Source = "recon"
)

// Protocol is the client-facing application protocol of a flow.
type Protocol string

const (
	ProtoHTTP1     Protocol = "http/1.1"
	ProtoHTTP2     Protocol = "h2"
	ProtoWebSocket Protocol = "ws"
)

// TLSInfo describes the client-side TLS session of an intercepted flow.
type TLSInfo struct {
	Version     string `json:"version"`
	CipherSuite string `json:"cipher_suite"`
	ServerName  string `json:"server_name"`
	ALPN        string `json:"alpn"`
}

// Message represents a single HTTP request or response.
type Message struct {
	Method      string              `json:"method"`
	URL         string              `json:"url"`
	HTTPVersion string              `json:"http_version"`
	StatusCode  int                 `json:"status_code"`
	Headers     map[string][]string `json:"headers"`
	Body        []byte              `json:"body"`
	// Raw holds the exact bytes seen on the wire (start line, headers in their
	// original order and casing, then the captured body) when the transport
	// preserved them. It is empty when only the parsed form is known; use
	// WireBytes for a best-effort rendering in that case.
	Raw []byte `json:"raw,omitempty"`
}

// Flow represents a single intercepted HTTP flow (request + response pair).
type Flow struct {
	ID           string        `json:"id"`
	ProjectID    string        `json:"project_id"`
	StartTime    time.Time     `json:"start_time"`
	Duration     time.Duration `json:"duration"`
	ClientAddr   string        `json:"client_addr"`
	ServerAddr   string        `json:"server_addr"`
	Scheme       string        `json:"scheme"`
	Host         string        `json:"host"`
	Port         int           `json:"port"`
	Request      *Message      `json:"request"`
	Response     *Message      `json:"response"`
	Error        string        `json:"error"`
	ScopeStatus  ScopeStatus   `json:"scope_status"`
	State        FlowState     `json:"state"`
	Tags         []string      `json:"tags"`
	Notes        string        `json:"notes"`
	Source       Source        `json:"source,omitempty"`
	Protocol     Protocol      `json:"protocol,omitempty"`
	TLS          *TLSInfo      `json:"tls,omitempty"`
	ParentFlowID string        `json:"parent_flow_id,omitempty"`
	// Partial is true when the flow was loaded from a metadata-only listing
	// and its bodies and headers have not been fetched yet (see
	// store.Store.GetFlow).
	Partial bool `json:"-"`
	// Summary carries list-level facts for a Partial flow (sizes, MIME) so
	// tables can render without loading bodies.
	Summary *FlowSummary `json:"-"`
}

// EffectiveSource returns the flow's Source, defaulting to proxy for records
// written before the field existed.
func (f *Flow) EffectiveSource() Source {
	if f == nil || f.Source == "" {
		return SourceProxy
	}
	return f.Source
}

// Tags the engine sets on flows. They are stored and searchable (tag:edited).
const (
	TagEdited            = "edited"         // changed by hand while intercepted
	TagModified          = "modified"       // rewritten by a hook
	TagHookError         = "hook-error"     // a hook failed; see Notes
	TagPassThrough       = "pass-through"   // tunnelled without TLS interception
	TagRequestTruncated  = "req-truncated"  // request body longer than the capture limit
	TagResponseTruncated = "resp-truncated" // response body longer than the capture limit
)

// HasTag reports whether the flow carries tag.
func (f *Flow) HasTag(tag string) bool { return f != nil && slices.Contains(f.Tags, tag) }

// AddTag adds tag unless the flow already has it.
func (f *Flow) AddTag(tag string) {
	if !f.HasTag(tag) {
		f.Tags = append(f.Tags, tag)
	}
}

// Snapshot returns a copy that later changes to f do not affect. Headers and
// bodies are shared, because they are replaced as a whole, never edited.
func (f *Flow) Snapshot() *Flow {
	c := *f
	c.Tags = slices.Clone(f.Tags)
	if f.Request != nil {
		r := *f.Request
		c.Request = &r
	}
	if f.Response != nil {
		r := *f.Response
		c.Response = &r
	}
	return &c
}

// FlowSummary is the lean metadata row used by tables and paginated listings.
// It never carries bodies.
type FlowSummary struct {
	ID          string        `json:"id"`
	StartTime   time.Time     `json:"start_time"`
	Duration    time.Duration `json:"duration"`
	Scheme      string        `json:"scheme"`
	Host        string        `json:"host"`
	Method      string        `json:"method"`
	URL         string        `json:"url"`
	Path        string        `json:"path"`
	Status      int           `json:"status"`
	ReqLen      int           `json:"req_len"`
	RespLen     int           `json:"resp_len"`
	MIME        string        `json:"mime"`
	Source      Source        `json:"source"`
	Protocol    Protocol      `json:"protocol"`
	ScopeStatus ScopeStatus   `json:"scope_status"`
	State       FlowState     `json:"state"`
	Error       string        `json:"error,omitempty"`
	Tags        []string      `json:"tags,omitempty"`
	Notes       string        `json:"notes,omitempty"`
	ParentID    string        `json:"parent_flow_id,omitempty"`
}

// Summarize derives the metadata row of a fully loaded flow.
func Summarize(f *Flow) FlowSummary {
	if f.Partial && f.Summary != nil {
		return *f.Summary // sizes and type cannot be computed without the bodies
	}
	s := FlowSummary{
		ID: f.ID, StartTime: f.StartTime, Duration: f.Duration, Scheme: f.Scheme,
		Host: f.Host, Source: f.EffectiveSource(), Protocol: f.Protocol,
		ScopeStatus: f.ScopeStatus, State: f.State, Error: f.Error, Tags: f.Tags,
		Notes: f.Notes, ParentID: f.ParentFlowID,
	}
	if f.Request != nil {
		s.Method = f.Request.Method
		s.URL = f.Request.URL
		s.Path = PathOf(f.Request.URL)
		s.ReqLen = len(f.Request.Body)
	}
	if f.Response != nil {
		s.Status = f.Response.StatusCode
		s.RespLen = len(f.Response.Body)
		s.MIME = MIMEOf(f.Response.Headers)
	}
	return s
}

// PartialFlow turns a summary back into a metadata-only flow, for list views
// that do not need headers or bodies.
func (s FlowSummary) PartialFlow() *Flow {
	f := &Flow{
		ID: s.ID, StartTime: s.StartTime, Duration: s.Duration, Scheme: s.Scheme,
		Host: s.Host, Error: s.Error, ScopeStatus: s.ScopeStatus, State: s.State,
		Tags: s.Tags, Notes: s.Notes, Source: s.Source, Protocol: s.Protocol,
		ParentFlowID: s.ParentID, Partial: true, Summary: &s,
	}
	if s.Method != "" || s.URL != "" {
		f.Request = &Message{Method: s.Method, URL: s.URL}
	}
	if s.Status != 0 {
		f.Response = &Message{StatusCode: s.Status}
	}
	return f
}

// PathOf returns the path and query of a URL, or the input when unparsable.
func PathOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

// MIMEOf returns the lower-cased media type of a Content-Type header.
func MIMEOf(h map[string][]string) string {
	ct := HeaderGet(h, "Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

// HeaderGet returns the first value of a header, matching names
// case-insensitively.
func HeaderGet(h map[string][]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// WireBytes returns the exact wire form of a request when it was captured,
// otherwise a canonical HTTP/1.1 rendering with headers sorted by name.
func (m *Message) WireBytes(isRequest bool) []byte {
	if m == nil {
		return nil
	}
	if len(m.Raw) > 0 {
		return m.Raw
	}
	var b bytes.Buffer
	version := m.HTTPVersion
	if version == "" || version == "HTTP/2" {
		version = "HTTP/1.1"
	}
	if isRequest {
		target := m.URL
		host := ""
		if u, err := url.Parse(m.URL); err == nil && u.Host != "" {
			target = u.RequestURI()
			host = u.Host
		}
		fmt.Fprintf(&b, "%s %s %s\r\n", m.Method, target, version)
		if host != "" && HeaderGet(m.Headers, "Host") == "" {
			fmt.Fprintf(&b, "Host: %s\r\n", host)
		}
	} else {
		fmt.Fprintf(&b, "%s %d %s\r\n", version, m.StatusCode, statusText(m.StatusCode))
	}
	names := make([]string, 0, len(m.Headers))
	for k := range m.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range m.Headers[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	b.Write(m.Body)
	return b.Bytes()
}

// maxDecodedBody bounds what DecodedBody inflates a compressed body to.
const maxDecodedBody = 32 << 20

// DecodedBody returns the body with its Content-Encoding undone, or the body
// as captured when it is not encoded or cannot be decoded. It decompresses on
// every call; callers that need it repeatedly should keep the result.
func (m *Message) DecodedBody() []byte {
	if m == nil {
		return nil
	}
	return httpenc.Text(m.Headers, m.Body, maxDecodedBody)
}

// Decoded returns the message with its Content-Encoding undone and that header
// removed, for scanning, display and editing. It is m itself when there is
// nothing to decode. complete is false when part of the body is missing.
func (m *Message) Decoded() (d *Message, complete bool) {
	if m == nil {
		return nil, true
	}
	body, complete, err := httpenc.Decode(m.Headers, m.Body, maxDecodedBody)
	if err != nil {
		return m, true
	}
	c := *m
	c.Body, c.Raw = body, nil
	c.Headers = make(map[string][]string, len(m.Headers))
	for k, v := range m.Headers {
		if !strings.EqualFold(k, "Content-Encoding") {
			c.Headers[k] = v
		}
	}
	return &c, complete
}

func statusText(code int) string {
	if t := http.StatusText(code); t != "" {
		return t
	}
	return strconv.Itoa(code)
}

// WSDirection is the direction of a WebSocket frame relative to the client.
type WSDirection string

const (
	WSClientToServer WSDirection = "client_to_server"
	WSServerToClient WSDirection = "server_to_client"
)

// WSMessage is one WebSocket frame relayed by the proxy. ConnID is the ID of
// the flow that carried the upgrade handshake.
type WSMessage struct {
	ID        string      `json:"id"`
	ConnID    string      `json:"conn_id"`
	Host      string      `json:"host"`
	Direction WSDirection `json:"direction"`
	Opcode    int         `json:"opcode"`
	Payload   []byte      `json:"payload"`
	Truncated bool        `json:"truncated,omitempty"`
	Time      time.Time   `json:"time"`
}

// OpcodeName returns the RFC 6455 name of a frame opcode.
func (w *WSMessage) OpcodeName() string {
	switch w.Opcode {
	case 0:
		return "continuation"
	case 1:
		return "text"
	case 2:
		return "binary"
	case 8:
		return "close"
	case 9:
		return "ping"
	case 10:
		return "pong"
	}
	return fmt.Sprintf("opcode-%d", w.Opcode)
}

// Severity ranks a Finding.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Rank orders severities for sorting and thresholds (info=0 … critical=4).
func (s Severity) Rank() int {
	switch s {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	}
	return 0
}

// Confidence is how sure a check is about a Finding.
type Confidence string

const (
	ConfidenceTentative Confidence = "tentative"
	ConfidenceFirm      Confidence = "firm"
	ConfidenceCertain   Confidence = "certain"
)

// FindingStatus is the triage state of a Finding.
type FindingStatus string

const (
	FindingOpen          FindingStatus = "open"
	FindingConfirmed     FindingStatus = "confirmed"
	FindingFalsePositive FindingStatus = "false_positive"
)

// Finding is an issue raised by the audit engine or an extension. It is
// shared by the TUI Issues workspace, the headless runner and the MCP server.
type Finding struct {
	ID          string        `json:"id"`
	CheckID     string        `json:"check_id"`
	Title       string        `json:"title"`
	Severity    Severity      `json:"severity"`
	Confidence  Confidence    `json:"confidence"`
	Host        string        `json:"host"`
	URL         string        `json:"url"`
	FlowIDs     []string      `json:"flow_ids"`
	Evidence    string        `json:"evidence"`
	Detail      string        `json:"detail"`
	Remediation string        `json:"remediation"`
	Source      string        `json:"source"` // passive, active, extension
	Status      FindingStatus `json:"status"`
	Notes       string        `json:"notes,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
}

// DedupKey identifies "the same issue" so repeated traffic does not raise it
// twice: one finding per check, host and path (query excluded).
func (f *Finding) DedupKey() string {
	p := f.URL
	if u, err := url.Parse(f.URL); err == nil {
		p = u.Path
	}
	return f.CheckID + "|" + strings.ToLower(f.Host) + "|" + p
}
