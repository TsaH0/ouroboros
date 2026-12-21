package msg

import "github.com/TsaH0/ouroboros/internal/model"

// --- Events (dispatched from proxy/backend to TUI) ---

// FlowStarted is emitted when a new flow begins.
type FlowStarted struct {
	Flow *model.Flow
}

// RequestReceived is emitted when the proxy receives the request headers/body.
type RequestReceived struct {
	FlowID string
	Req    *model.Message
}

// InterceptionRequired is emitted when a flow matches intercept rules and is paused.
type InterceptionRequired struct {
	FlowID string
}

// ResponseReceived is emitted when the proxy receives the upstream response.
type ResponseReceived struct {
	FlowID string
	Resp   *model.Message
}

// FlowCompleted is emitted when a flow finishes (success, drop, or error).
type FlowCompleted struct {
	Flow *model.Flow
}

// --- Commands (dispatched from TUI to proxy/backend) ---

// ForwardInterceptedFlow instructs the proxy to release a paused flow.
// If Edited is non-nil, the proxy forwards the edited request instead of the original.
type ForwardInterceptedFlow struct {
	FlowID string
	Edited *EditedRequest
}

// EditedRequest carries an edited request for intercept forward. Empty or nil
// fields are forwarded as captured; a non-nil empty Body removes the body.
type EditedRequest struct {
	Method  string
	URL     string
	Headers map[string][]string
	Body    []byte
}

// DropInterceptedFlow instructs the proxy to drop a paused flow.
type DropInterceptedFlow struct {
	FlowID string
}

// ScopePresetChangedMsg is emitted when the active scope preset changes.
// History panes react by re-filtering their display.
type ScopePresetChangedMsg struct {
	PresetID   string // new active preset ID (empty = global)
	PresetName string // human-readable name for status bar
}

// --- Engine events added with the event bus ---

// ResponseInterceptionRequired is emitted when a response matches the
// response-intercept rules and is held until forwarded or dropped.
type ResponseInterceptionRequired struct {
	FlowID string
	Flow   *model.Flow
}

// ForwardInterceptedResponse releases a held response. Edited, when non-nil,
// replaces the status, headers and body sent to the client.
type ForwardInterceptedResponse struct {
	FlowID string
	Edited *EditedResponse
}

// EditedResponse carries an edited response for intercept forward.
type EditedResponse struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
}

// DropInterceptedResponse drops a held response; the client gets a 502.
type DropInterceptedResponse struct {
	FlowID string
}

// WSFrame is emitted for every WebSocket frame relayed by the proxy.
type WSFrame struct {
	Msg *model.WSMessage
}

// FindingRaised is emitted when the audit engine or an extension records a
// new finding.
type FindingRaised struct {
	Finding *model.Finding
}

// SitemapChanged is emitted (coalesced) when the passive sitemap gains nodes.
type SitemapChanged struct{}
