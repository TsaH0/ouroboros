package tui

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
)

// DetailModel shows a single flow's request and response details.
type DetailModel struct {
	flow       *model.Flow
	viewport   viewport.Model
	keymap     detailKeyMap
	width      int
	height     int
	editing    bool
	prettyJSON bool
	viewTab    int // 0=both, 1=request, 2=response
	statusNote string
	methodIn   textinput.Model
	urlIn      textinput.Model
	headersIn  textarea.Model
	bodyIn     textarea.Model
	focusIdx   int // 0=method,1=url,2=headers,3=body
}

type detailKeyMap struct {
	forward     key.Binding
	forwardEdit key.Binding // insert mode: must not be a printable key
	drop        key.Binding
	back        key.Binding
	edit        key.Binding
	done        key.Binding
	next        key.Binding
	prev        key.Binding
	repeater    key.Binding
	pretty      key.Binding
	copyCurl    key.Binding
	switchTab   key.Binding
}

// detailOpenRepeaterMsg asks AppModel to open a repeater for the flow.
type detailOpenRepeaterMsg struct {
	flow *model.Flow
}

func NewDetailModel(flow *model.Flow, width, height int) DetailModel {
	vp := viewport.New(viewport.WithWidth(max(20, width-2)), viewport.WithHeight(max(4, height-5)))
	vp.SoftWrap = true

	methodIn := textinput.New()
	methodIn.Placeholder = "GET"
	urlIn := textinput.New()
	urlIn.Placeholder = "https://example.com/api"
	headersIn := textarea.New()
	headersIn.Placeholder = "Content-Type: application/json"
	bodyIn := textarea.New()
	bodyIn.Placeholder = `{"key": "value"}`
	if flow != nil && flow.Request != nil {
		methodIn.SetValue(flow.Request.Method)
		urlIn.SetValue(flow.Request.URL)
		headersIn.SetValue(renderHeadersForEdit(flow.Request.Headers))
		bodyIn.SetValue(string(flow.Request.Body))
	}

	m := DetailModel{
		flow:       flow,
		viewport:   vp,
		prettyJSON: true,
		methodIn:   methodIn,
		urlIn:      urlIn,
		headersIn:  headersIn,
		bodyIn:     bodyIn,
		width:      width,
		height:     height,
		keymap: detailKeyMap{
			forward:     key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "forward")),
			forwardEdit: key.NewBinding(key.WithKeys("f5", "ctrl+j"), key.WithHelp("f5", "forward edited")),
			drop:        key.NewBinding(key.WithKeys("d"), key.WithHelp("d", "drop")),
			back:        key.NewBinding(key.WithKeys("q", "esc"), key.WithHelp("q", "back")),
			edit:        key.NewBinding(key.WithKeys("e", "i"), key.WithHelp("e", "edit")),
			done:        key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "done")),
			next:        key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "next field")),
			prev:        key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "prev")),
			repeater:    key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "repeater")),
			pretty:      key.NewBinding(key.WithKeys("p"), key.WithHelp("p", "pretty JSON")),
			copyCurl:    key.NewBinding(key.WithKeys("y"), key.WithHelp("y", "copy cURL")),
			switchTab:   key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "req/resp tab")),
		},
	}
	m.refreshContent()
	return m
}

func (m *DetailModel) refreshContent() {
	m.viewport.SetContent(renderFlowDetailMode(m.flow, m.viewTab, m.prettyJSON))
}

func (m *DetailModel) isIntercepted() bool {
	return m.flow != nil && m.flow.State == model.FlowIntercepted
}

func (m DetailModel) Init() tea.Cmd {
	return nil
}

func (m DetailModel) Update(mgs tea.Msg) (DetailModel, tea.Cmd) {
	switch v := mgs.(type) {
	case tea.PasteMsg:
		if m.editing {
			return m.updateEditInputs(mgs)
		}
		return m, nil
	case tea.WindowSizeMsg:
		m.width = v.Width
		m.height = v.Height
		m.viewport.SetWidth(max(20, v.Width-2))
		m.viewport.SetHeight(max(4, v.Height-5))
		if m.editing {
			m.headersIn.SetWidth(max(20, v.Width-4))
			m.bodyIn.SetWidth(max(20, v.Width-4))
		}
		return m, nil
	case tea.KeyPressMsg:
		if m.editing {
			switch {
			case key.Matches(v, m.keymap.done):
				m.editing = false
				m.methodIn.Blur()
				m.urlIn.Blur()
				m.headersIn.Blur()
				m.bodyIn.Blur()
				return m, nil
			case key.Matches(v, m.keymap.next):
				m.focusIdx = (m.focusIdx + 1) % 4
				m.updateEditFocus()
				return m, nil
			case key.Matches(v, m.keymap.prev):
				m.focusIdx = (m.focusIdx + 3) % 4
				m.updateEditFocus()
				return m, nil
			case key.Matches(v, m.keymap.forwardEdit):
				// Forward with the current edits without leaving insert mode.
				return m, m.forwardCmd()
			}
			return m.updateEditInputs(mgs)
		}
		switch {
		case key.Matches(v, m.keymap.forward):
			return m, m.forwardCmd()
		case key.Matches(v, m.keymap.drop):
			return m, func() tea.Msg { return msg.DropInterceptedFlow{FlowID: m.flow.ID} }
		case key.Matches(v, m.keymap.edit):
			if m.isIntercepted() {
				m.editing = true
				m.focusIdx = 0
				m.updateEditFocus()
				return m, nil
			}
		case key.Matches(v, m.keymap.repeater):
			return m, func() tea.Msg { return detailOpenRepeaterMsg{flow: m.flow} }
		case key.Matches(v, m.keymap.pretty):
			m.prettyJSON = !m.prettyJSON
			if m.prettyJSON {
				m.statusNote = "Pretty JSON: ON"
			} else {
				m.statusNote = "Pretty JSON: OFF (raw)"
			}
			m.refreshContent()
			return m, nil
		case key.Matches(v, m.keymap.switchTab):
			m.viewTab = (m.viewTab + 1) % 3
			m.viewport.GotoTop()
			m.refreshContent()
			return m, nil
		case key.Matches(v, m.keymap.copyCurl):
			if curl := buildCurlFromFlow(m.flow); curl != "" {
				if err := copyToClipboard(curl); err != nil {
					m.statusNote = "Clipboard unavailable"
				} else {
					m.statusNote = "✓ Copied cURL to clipboard"
				}
			}
			return m, nil
		case key.Matches(v, m.keymap.back):
			return m, func() tea.Msg { return backToListMsg{} }
		}
	}

	var cmd tea.Cmd
	m.viewport, cmd = m.viewport.Update(mgs)
	return m, cmd
}

func (m DetailModel) forwardCmd() tea.Cmd {
	return func() tea.Msg {
		if m.isIntercepted() {
			return msg.ForwardInterceptedFlow{
				FlowID: m.flow.ID,
				Edited: &msg.EditedRequest{
					Method:  strings.TrimSpace(m.methodIn.Value()),
					URL:     strings.TrimSpace(m.urlIn.Value()),
					Headers: parseHeadersForDetail(m.headersIn.Value()),
					Body:    []byte(m.bodyIn.Value()),
				},
			}
		}
		return msg.ForwardInterceptedFlow{FlowID: m.flow.ID}
	}
}

func (m *DetailModel) updateEditFocus() {
	m.methodIn.Blur()
	m.urlIn.Blur()
	m.headersIn.Blur()
	m.bodyIn.Blur()
	if !m.editing {
		return
	}
	switch m.focusIdx {
	case 0:
		m.methodIn.Focus()
	case 1:
		m.urlIn.Focus()
	case 2:
		m.headersIn.Focus()
	case 3:
		m.bodyIn.Focus()
	}
}

func (m DetailModel) updateEditInputs(mgs tea.Msg) (DetailModel, tea.Cmd) {
	var cmd tea.Cmd
	switch m.focusIdx {
	case 0:
		m.methodIn, cmd = m.methodIn.Update(mgs)
	case 1:
		m.urlIn, cmd = m.urlIn.Update(mgs)
	case 2:
		m.headersIn, cmd = m.headersIn.Update(mgs)
	case 3:
		m.bodyIn, cmd = m.bodyIn.Update(mgs)
	}
	return m, cmd
}

func (m DetailModel) View() tea.View {
	if m.editing && m.isIntercepted() {
		header := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205")).
			Width(m.width).Align(lipgloss.Center).
			Render(" ◉ Ouroboros — Intercept Edit [INSERT] ")
		labelStyle := lipgloss.NewStyle().Width(10)
		activeStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205"))
		contentWidth := max(20, m.width-4)
		m.methodIn.SetWidth(max(8, contentWidth-10))
		m.urlIn.SetWidth(max(12, contentWidth-10))
		m.headersIn.SetWidth(contentWidth)
		m.headersIn.SetHeight(max(5, (m.height-12)/2))
		m.bodyIn.SetWidth(contentWidth)
		m.bodyIn.SetHeight(max(5, (m.height-12)/2))
		methodLine := m.renderFieldLabel(0, labelStyle, activeStyle, "Method:") + m.methodIn.View()
		urlLine := m.renderFieldLabel(1, labelStyle, activeStyle, "URL:") + m.urlIn.View()
		headersLine := m.renderFieldLabel(2, labelStyle, activeStyle, "Headers:") + "\n" + m.headersIn.View()
		bodyLine := m.renderFieldLabel(3, labelStyle, activeStyle, "Body:") + "\n" + m.bodyIn.View()
		helpLine := lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("INSERT  tab/shift+tab: field  f5/ctrl+j: forward edited  esc: normal mode (then f: forward, d: drop)")
		s := lipgloss.JoinVertical(lipgloss.Left, header, methodLine, urlLine, headersLine, bodyLine, helpLine)
		return tea.View{Content: s, AltScreen: true}
	}

	// Tabbed inspector header strip with method, status, duration, and size metadata.
	tabs := []string{"All", "Request", "Response"}
	var tabParts []string
	for i, t := range tabs {
		if i == m.viewTab {
			tabParts = append(tabParts, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color(colAccent)).Render(" "+t+" "))
		} else {
			tabParts = append(tabParts, lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(" "+t+" "))
		}
	}
	meta := ""
	if m.flow != nil {
		var metaParts []string
		if m.flow.Request != nil {
			metaParts = append(metaParts, renderMethodBadge(m.flow.Request.Method)+" "+sanitizeForTUI(m.flow.Host))
		}
		if m.flow.Response != nil {
			metaParts = append(metaParts, renderStatusBadge(m.flow.Response.StatusCode))
			metaParts = append(metaParts, lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(
				fmt.Sprintf("%dms · %s", m.flow.Duration.Milliseconds(), formatByteSize(len(m.flow.Response.Body)))))
		}
		if m.isIntercepted() {
			metaParts = append(metaParts, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colRed)).Render("● PAUSED"))
		}
		meta = "  " + strings.Join(metaParts, "  ")
	}
	prettyTag := "raw"
	if m.prettyJSON {
		prettyTag = "pretty"
	}
	header := strings.Join(tabParts, "") + meta +
		lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("  ["+prettyTag+"]")

	helpLine := "tab: view  j/k: scroll  p: pretty/raw  y: copy cURL  r: repeater  q/esc: close"
	if m.isIntercepted() {
		helpLine = "e: edit  f: forward  d: drop  r: repeater  p: pretty  y: cURL  q/esc: close"
	}
	if m.statusNote != "" {
		helpLine = lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen)).Render(m.statusNote) + "  │  " + helpLine
	}
	help := lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(helpLine)
	body := m.viewport.View()
	s := lipgloss.JoinVertical(lipgloss.Left, header, body, help)
	return tea.View{Content: s, AltScreen: true}
}

func (m DetailModel) renderFieldLabel(idx int, base, active lipgloss.Style, label string) string {
	if m.focusIdx == idx {
		return active.Render("▶ " + strings.TrimSuffix(label, ":") + ":")
	}
	return base.Render(label)
}

func maxDetail(a, b int) int {
	if a > b {
		return a
	}
	return b
}

var _ = maxDetail // avoid unused if max defined elsewhere

func renderHeadersForEdit(h map[string][]string) string {
	var b strings.Builder
	for _, k := range sortedHeaderNames(h) {
		for _, v := range h[k] {
			b.WriteString(k + ": " + v + "\n")
		}
	}
	return b.String()
}

// sortedHeaderNames returns header names in a stable, case-insensitive order
// so a flow renders the same way every time it is opened.
func sortedHeaderNames(h map[string][]string) []string {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		li, lj := strings.ToLower(names[i]), strings.ToLower(names[j])
		if li != lj {
			return li < lj
		}
		return names[i] < names[j]
	})
	return names
}

// writeHeaders renders headers, sorted and sanitised, one per line.
func writeHeaders(b *strings.Builder, h map[string][]string) {
	for _, k := range sortedHeaderNames(h) {
		for _, v := range h[k] {
			fmt.Fprintf(b, "%s: %s\n", sanitizeForTUI(k), sanitizeForTUI(v))
		}
	}
}

func parseHeadersForDetail(s string) map[string][]string {
	h := make(map[string][]string)
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		h[k] = append(h[k], v)
	}
	return h
}

func renderFlowDetail(flow *model.Flow) string {
	return renderFlowDetailMode(flow, 0, true)
}

func renderFlowDetailMode(flow *model.Flow, tab int, prettyJSON bool) string {
	if flow == nil {
		return "(no flow selected)"
	}
	var b strings.Builder
	secStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent))

	if tab == 0 || tab == 1 {
		b.WriteString(secStyle.Render("── Request ──") + "\n")
		b.WriteString(renderRequestBlock(flow.Request, prettyJSON))
	}

	if tab == 0 {
		b.WriteByte('\n')
	}

	if tab == 0 || tab == 2 {
		b.WriteString(secStyle.Render("── Response ──") + "\n")
		b.WriteString(renderResponseBlock(flow.Response, prettyJSON))
	}

	if flow.Error != "" {
		b.WriteString("\n" + lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colRed)).Render("Error: ") + sanitizeForTUI(flow.Error) + "\n")
	}

	return b.String()
}

// renderBody safely renders a body that may be binary, compressed, or truncated.
// It never emits raw control bytes that corrupt the TUI.
func renderBody(data []byte, headers map[string][]string, label string) string {
	return renderFormattedBody(data, headers, label, false)
}

func renderBodyInner(data []byte, headers map[string][]string, label string) string {
	const previewLimit = 8192
	truncated := false
	if len(data) > previewLimit {
		data = data[:previewLimit]
		truncated = true
	}
	if isBinary(data) {
		ct := headerGet(headers, "content-type")
		if ct != "" {
			ct = " (" + ct + ")"
		}
		header := lipgloss.NewStyle().Foreground(lipgloss.Color("220")).Render(
			fmt.Sprintf("[%s: %d bytes binary%s — hex preview]", label, len(data), ct))
		hexPreview := hexDump(data, 32)
		if truncated {
			hexPreview += lipgloss.NewStyle().Foreground(lipgloss.Color("240")).Render("\n... truncated, full body not shown")
		}
		return header + "\n" + hexPreview
	}
	// Text — ensure valid UTF-8 and no stray controls
	if !utf8.Valid(data) {
		return lipgloss.NewStyle().Foreground(lipgloss.Color("220")).Render(fmt.Sprintf("[%s: %d bytes non-UTF8 binary]", label, len(data))) + "\n" + hexDump(data, 32)
	}
	s := sanitizeForTUI(string(data))
	if truncated {
		s += lipgloss.NewStyle().Foreground(lipgloss.Color("240")).Render("\n... truncated to 8KB preview")
	}
	return s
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
	if bytes.Contains(data, []byte{0}) {
		return true
	}
	nonPrint := 0
	sample := data
	if len(sample) > 512 {
		sample = sample[:512]
	}
	for _, b := range sample {
		if b < 32 && b != 9 && b != 10 && b != 13 {
			nonPrint++
		}
		if b == 0xFF || b == 0xFE {
			return true
		}
	}
	return nonPrint > len(sample)/10
}

// sanitizeForTUI replaces every control character except tab and newline
// with '·' so text from the network cannot drive the terminal.
func sanitizeForTUI(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n':
			b.WriteRune(r)
		case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
			b.WriteRune('·')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// gzipPreviewLimit bounds decompression for display.
const gzipPreviewLimit = 64 << 10

// tryGzip decompresses at most gzipPreviewLimit+1 bytes; a result longer
// than gzipPreviewLimit means the body was truncated.
func tryGzip(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, gzipPreviewLimit+1))
}

func hexDump(data []byte, cols int) string {
	var b strings.Builder
	for i := 0; i < len(data); i += cols {
		end := i + cols
		if end > len(data) {
			end = len(data)
		}
		chunk := data[i:end]
		b.WriteString(fmt.Sprintf("%04x: ", i))
		for _, c := range chunk {
			b.WriteString(fmt.Sprintf("%02x ", c))
		}
		if len(chunk) < cols {
			b.WriteString(strings.Repeat("   ", cols-len(chunk)))
		}
		b.WriteString("|")
		for _, c := range chunk {
			if c >= 32 && c < 127 {
				b.WriteRune(rune(c))
			} else {
				b.WriteRune('.')
			}
		}
		b.WriteString("|\n")
		if b.Len() > 3000 {
			b.WriteString("...\n")
			break
		}
	}
	return b.String()
}
