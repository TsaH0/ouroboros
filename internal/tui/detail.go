package tui

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/repeater"
)

// flowPart selects which half of a flow the viewer shows.
type flowPart int

const (
	partBoth flowPart = iota
	partRequest
	partResponse
)

var flowPartNames = []string{"All", "Request", "Response"}

// viewMode selects how the viewer renders messages.
type viewMode int

const (
	viewPretty viewMode = iota
	viewRaw
	viewHeaders
	viewParams
	viewHex
)

var viewModeNames = []string{"Pretty", "Raw", "Headers", "Params", "Hex"}

// DetailModel is the full flow viewer. For a flow paused at the request it is
// also the editor that forwards or drops it.
type DetailModel struct {
	requestEditor
	flow       *model.Flow
	viewport   viewport.Model
	keymap     detailKeyMap
	width      int
	height     int
	editing    bool
	mode       viewMode
	part       flowPart
	statusNote string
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
	modeNext    key.Binding
	modePrev    key.Binding
	copyCurl    key.Binding
	switchPart  key.Binding
}

// detailOpenRepeaterMsg asks AppModel to open a repeater for the flow.
type detailOpenRepeaterMsg struct {
	flow *model.Flow
}

// forwardEditedMsg asks AppModel to release a paused request with the edits
// made in a viewer or in $EDITOR.
type forwardEditedMsg struct {
	flow  *model.Flow
	edits repeater.Edits
}

// NewDetailModel creates a viewer for flow.
func NewDetailModel(flow *model.Flow, width, height int) DetailModel {
	vp := viewport.New(viewport.WithWidth(max(20, width-2)), viewport.WithHeight(max(4, height-5)))
	vp.SoftWrap = true
	var req *model.Message
	if flow != nil {
		req = flow.Request
	}
	m := DetailModel{
		requestEditor: newRequestEditor(req, flow.HasTag(model.TagRequestTruncated)),
		flow:          flow,
		viewport:      vp,
		width:         width,
		height:        height,
		keymap: detailKeyMap{
			forward:     key.NewBinding(key.WithKeys("f")),
			forwardEdit: key.NewBinding(key.WithKeys("f5", "ctrl+j")),
			drop:        key.NewBinding(key.WithKeys("d")),
			back:        key.NewBinding(key.WithKeys("q", "esc")),
			edit:        key.NewBinding(key.WithKeys("e", "i")),
			done:        key.NewBinding(key.WithKeys("esc")),
			next:        key.NewBinding(key.WithKeys("tab")),
			prev:        key.NewBinding(key.WithKeys("shift+tab")),
			repeater:    key.NewBinding(key.WithKeys("r")),
			pretty:      key.NewBinding(key.WithKeys("p")),
			modeNext:    key.NewBinding(key.WithKeys("m", "right")),
			modePrev:    key.NewBinding(key.WithKeys("M", "left")),
			copyCurl:    key.NewBinding(key.WithKeys("y")),
			switchPart:  key.NewBinding(key.WithKeys("tab")),
		},
	}
	m.refreshContent()
	return m
}

func (m *DetailModel) refreshContent() {
	m.viewport.SetContent(renderFlow(m.flow, m.part, m.mode))
}

func (m *DetailModel) setMode(mode viewMode) {
	n := viewMode(len(viewModeNames))
	m.mode = (mode + n) % n
	m.viewport.GotoTop()
	m.refreshContent()
}

func (m *DetailModel) isIntercepted() bool {
	return m.flow != nil && m.flow.State == model.FlowIntercepted
}

func (m DetailModel) Init() tea.Cmd { return nil }

func (m DetailModel) Update(mgs tea.Msg) (DetailModel, tea.Cmd) {
	switch v := mgs.(type) {
	case tea.PasteMsg:
		if m.editing {
			return m, m.updateField(mgs)
		}
		return m, nil
	case tea.WindowSizeMsg:
		m.width, m.height = v.Width, v.Height
		m.viewport.SetWidth(max(20, v.Width-2))
		m.viewport.SetHeight(max(4, v.Height-5))
		return m, nil
	case tea.KeyPressMsg:
		if m.editing {
			return m.updateInsertMode(v)
		}
		if handled, cmd := m.handleNormalKey(v); handled {
			return m, cmd
		}
	}

	var cmd tea.Cmd
	m.viewport, cmd = m.viewport.Update(mgs)
	return m, cmd
}

func (m DetailModel) updateInsertMode(v tea.KeyPressMsg) (DetailModel, tea.Cmd) {
	switch {
	case key.Matches(v, m.keymap.done):
		m.editing = false
		m.blur()
		return m, nil
	case key.Matches(v, m.keymap.next):
		m.focusIdx = (m.focusIdx + 1) % fieldCount
		m.focusField()
		return m, nil
	case key.Matches(v, m.keymap.prev):
		m.focusIdx = (m.focusIdx + fieldCount - 1) % fieldCount
		m.focusField()
		return m, nil
	case key.Matches(v, m.keymap.forwardEdit):
		// Forward with the current edits without leaving insert mode.
		return m, m.forwardCmd()
	}
	return m, m.updateField(v)
}

func (m *DetailModel) handleNormalKey(v tea.KeyPressMsg) (bool, tea.Cmd) {
	switch {
	case key.Matches(v, m.keymap.back):
		return true, func() tea.Msg { return backToListMsg{} }
	case key.Matches(v, m.keymap.modeNext):
		m.setMode(m.mode + 1)
		return true, nil
	case key.Matches(v, m.keymap.modePrev):
		m.setMode(m.mode - 1)
		return true, nil
	case key.Matches(v, m.keymap.pretty):
		if m.mode == viewPretty {
			m.setMode(viewRaw)
		} else {
			m.setMode(viewPretty)
		}
		return true, nil
	case key.Matches(v, m.keymap.switchPart):
		m.part = (m.part + 1) % flowPart(len(flowPartNames))
		m.viewport.GotoTop()
		m.refreshContent()
		return true, nil
	}
	if m.flow == nil {
		return false, nil
	}
	switch {
	case key.Matches(v, m.keymap.forward), key.Matches(v, m.keymap.drop), key.Matches(v, m.keymap.edit):
		if !m.isIntercepted() {
			m.statusNote = "This flow is not paused"
			return true, nil
		}
		switch {
		case key.Matches(v, m.keymap.forward):
			return true, m.forwardCmd()
		case key.Matches(v, m.keymap.drop):
			id := m.flow.ID
			return true, func() tea.Msg { return msg.DropInterceptedFlow{FlowID: id} }
		}
		m.editing = true
		m.focusIdx = fieldMethod
		m.focusField()
		return true, nil
	case key.Matches(v, m.keymap.repeater):
		flow := m.flow
		return true, func() tea.Msg { return detailOpenRepeaterMsg{flow: flow} }
	case key.Matches(v, m.keymap.copyCurl):
		m.statusNote = copyCurlNote(buildCurlFromFlow(m.flow))
		return true, nil
	}
	return false, nil
}

func (m *DetailModel) forwardCmd() tea.Cmd {
	forward := forwardEditedMsg{flow: m.flow, edits: m.edits()}
	return func() tea.Msg { return forward }
}

func (m DetailModel) View() tea.View {
	if m.editing && m.isIntercepted() {
		return tea.View{Content: m.editorView(), AltScreen: true}
	}
	help := "tab: req/resp  m: mode  p: pretty/raw  j/k: scroll  y: copy cURL  r: repeater  q/esc: close"
	if m.isIntercepted() {
		help = "e: edit  ^e: $EDITOR  f: forward  d: drop  r: repeater  m: mode  y: cURL  q/esc: close"
	}
	footer := stMuted.Render(help)
	if m.statusNote != "" {
		footer = stOK.Render(m.statusNote) + stMuted.Render("  │  "+help)
	}
	s := lipgloss.JoinVertical(lipgloss.Left, m.headerView(), m.viewport.View(), footer)
	return tea.View{Content: s, AltScreen: true}
}

// headerView shows the part and mode tabs with the flow's metadata.
func (m DetailModel) headerView() string {
	tabs := func(names []string, active int) string {
		var b strings.Builder
		for i, name := range names {
			style := stMuted
			if i == active {
				style = stTab
			}
			b.WriteString(style.Render(" " + name + " "))
		}
		return b.String()
	}
	out := tabs(flowPartNames, int(m.part)) + stMuted.Render("│") + tabs(viewModeNames, int(m.mode))
	if m.flow == nil {
		return out
	}
	meta := ""
	if m.flow.Request != nil {
		meta += "  " + renderMethodBadge(m.flow.Request.Method) + " " + sanitizeForTUI(m.flow.Host)
	}
	if m.flow.Response != nil {
		meta += "  " + renderStatusBadge(m.flow.Response.StatusCode) + stMuted.Render(fmt.Sprintf("  %dms · %s",
			m.flow.Duration.Milliseconds(), formatByteSize(len(m.flow.Response.Body))))
	}
	if m.isIntercepted() {
		meta += "  " + stErr.Bold(true).Render("● PAUSED")
	}
	if lipgloss.Width(out+meta) > m.width {
		return out + "\n" + truncate(meta, m.width)
	}
	return out + meta
}

func (m DetailModel) editorView() string {
	width := max(20, m.width-4)
	fieldHeight := max(5, (m.height-12)/2)
	m.methodIn.SetWidth(max(8, width-10))
	m.urlIn.SetWidth(max(12, width-10))
	m.headersIn.SetWidth(width)
	m.headersIn.SetHeight(fieldHeight)
	m.bodyIn.SetWidth(width)
	m.bodyIn.SetHeight(fieldHeight)
	return lipgloss.JoinVertical(lipgloss.Left,
		stInsert.Width(m.width).Align(lipgloss.Center).Render(" ◉ Ouroboros — Intercept Edit [INSERT] "),
		m.fieldLabel(fieldMethod)+m.methodIn.View(),
		m.fieldLabel(fieldURL)+m.urlIn.View(),
		m.fieldLabel(fieldHeaders)+"\n"+m.headersIn.View(),
		m.fieldLabel(fieldBody)+"\n"+m.bodyIn.View(),
		stMuted.Render("INSERT  tab/shift+tab: field  f5/ctrl+j: forward edited  esc: normal mode (then f: forward, d: drop)"),
	)
}

// renderFlow renders part of a flow for the viewer. Everything from the
// network is sanitised.
func renderFlow(flow *model.Flow, part flowPart, mode viewMode) string {
	if flow == nil {
		return "(no flow selected)"
	}
	if mode == viewParams {
		return renderInspector(flow)
	}
	var b strings.Builder
	if part != partResponse {
		b.WriteString(stTitle.Render("── Request ──") + "\n")
		b.WriteString(renderMessage(flow.Request, true, mode))
	}
	if part == partBoth {
		b.WriteByte('\n')
	}
	if part != partRequest {
		b.WriteString(stTitle.Render("── Response ──") + "\n")
		b.WriteString(renderMessage(flow.Response, false, mode))
	}
	if note := truncationNote(flow); note != "" {
		b.WriteString("\n" + stWarn.Render(note) + "\n")
	}
	if flow.Error != "" {
		b.WriteString("\n" + stErr.Bold(true).Render("Error: ") + sanitizeForTUI(flow.Error) + "\n")
	}
	return b.String()
}

func renderMessage(m *model.Message, isRequest bool, mode viewMode) string {
	if m != nil {
		switch mode {
		case viewRaw:
			raw, cut := clip(m.WireBytes(isRequest), viewerBodyLimit)
			return sanitizeForTUI(string(raw)) + clipNote(cut, viewerBodyLimit) + "\n"
		case viewHex:
			raw := m.WireBytes(isRequest)
			_, cut := clip(raw, viewerHexLimit)
			return hexDump(raw, 16, viewerHexLimit) + clipNote(cut, viewerHexLimit) + "\n"
		case viewHeaders:
			head := *m
			head.Body = nil
			m = &head
		}
	}
	opts := bodyOptions{pretty: mode == viewPretty, limit: viewerBodyLimit}
	if isRequest {
		return renderRequestBlock(m, opts)
	}
	return renderResponseBlock(m, opts)
}

// truncationNote says which captured bodies are incomplete, or "".
func truncationNote(flow *model.Flow) string {
	req, resp := flow.HasTag(model.TagRequestTruncated), flow.HasTag(model.TagResponseTruncated)
	switch {
	case req && resp:
		return "Both bodies are longer than the capture limit; only their start was recorded."
	case req:
		return "The request body is longer than the capture limit; only its start was recorded."
	case resp:
		return "The response body is longer than the capture limit; only its start was recorded."
	}
	return ""
}
