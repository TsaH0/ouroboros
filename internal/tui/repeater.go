package tui

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
)

// RepeaterModel shows a Burp/Caido-style side-by-side request editor and
// response viewer (stacked vertically on narrow terminals).
type RepeaterModel struct {
	flow            *model.Flow
	methodIn        textinput.Model
	urlIn           textinput.Model
	headersIn       textarea.Model
	bodyIn          textarea.Model
	respView        viewport.Model
	keymap          repeaterKeyMap
	resp            *model.Message
	respErr         error
	respDuration    time.Duration
	timing          string // DNS/connect/TLS/TTFB breakdown when available
	http2           bool   // send with an h2-capable client (engine only)
	sending         bool
	prettyJSON      bool
	followRedirects bool
	statusNote      string
	width           int
	height          int
	focusIdx        int  // 0=method, 1=url, 2=headers, 3=body, 4=response
	editing         bool // vim-style insert mode for the selected request field
	scopeBlocked    bool // true when out-of-scope and awaiting confirmation
}

type repeaterKeyMap struct {
	send      key.Binding
	sendEdit  key.Binding // insert mode: non-printable keys only
	back      key.Binding
	next      key.Binding
	prev      key.Binding
	fieldNext key.Binding // insert mode: non-printable keys only
	fieldPrev key.Binding
	edit      key.Binding
	done      key.Binding
	pretty    key.Binding
	redirect  key.Binding
	copyCurl  key.Binding
}

func NewRepeaterModel(flow *model.Flow, width, height int) RepeaterModel {
	methodIn := textinput.New()
	methodIn.Placeholder = "GET"

	urlIn := textinput.New()
	urlIn.Placeholder = "https://example.com/api"

	headersIn := textarea.New()
	headersIn.Placeholder = "Content-Type: application/json"

	bodyIn := textarea.New()
	bodyIn.Placeholder = `{"key": "value"}`

	respView := viewport.New(viewport.WithWidth(max(20, width/2-4)), viewport.WithHeight(max(5, height-6)))
	respView.SoftWrap = true

	m := RepeaterModel{
		flow:       flow,
		methodIn:   methodIn,
		urlIn:      urlIn,
		headersIn:  headersIn,
		bodyIn:     bodyIn,
		respView:   respView,
		prettyJSON: true,
		width:      width,
		height:     height,
		keymap: repeaterKeyMap{
			send:      key.NewBinding(key.WithKeys("enter", "s", "f5", "ctrl+j"), key.WithHelp("enter/s/f5", "send")),
			sendEdit:  key.NewBinding(key.WithKeys("f5", "ctrl+j"), key.WithHelp("f5/ctrl+j", "send")),
			back:      key.NewBinding(key.WithKeys("q", "esc"), key.WithHelp("q", "back")),
			next:      key.NewBinding(key.WithKeys("j", "down", "tab"), key.WithHelp("j/tab", "next")),
			prev:      key.NewBinding(key.WithKeys("k", "up", "shift+tab"), key.WithHelp("k", "prev")),
			fieldNext: key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "next field")),
			fieldPrev: key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "prev field")),
			edit:      key.NewBinding(key.WithKeys("i"), key.WithHelp("i", "edit")),
			done:      key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "normal")),
			pretty:    key.NewBinding(key.WithKeys("p"), key.WithHelp("p", "pretty JSON")),
			redirect:  key.NewBinding(key.WithKeys("R"), key.WithHelp("R", "redirects")),
			copyCurl:  key.NewBinding(key.WithKeys("y"), key.WithHelp("y", "copy cURL")),
		},
	}

	if flow != nil && flow.Request != nil {
		m.methodIn.SetValue(flow.Request.Method)
		m.urlIn.SetValue(flow.Request.URL)
		m.headersIn.SetValue(renderHeaders(flow.Request.Headers))
		m.bodyIn.SetValue(string(flow.Request.Body))
	}
	m.updateFocus()

	return m
}

func (m RepeaterModel) Init() tea.Cmd {
	return nil
}

func (m RepeaterModel) Update(mgs tea.Msg) (RepeaterModel, tea.Cmd) {
	switch v := mgs.(type) {
	case repeaterResultMsg:
		m.sending = false
		m.respDuration = v.duration
		m.timing = v.timing
		setRepeaterResponse(&m, v.resp, v.err)
		return m, nil
	case repeaterScopeBlockMsg:
		m.sending = false
		m.scopeBlocked = true
		return m, nil
	case tea.PasteMsg:
		if m.editing {
			return m.updateFocusedInput(mgs)
		}
		return m, nil
	case tea.WindowSizeMsg:
		m.width = v.Width
		m.height = v.Height
		return m, nil
	case tea.KeyPressMsg:
		if m.scopeBlocked {
			switch {
			case key.Matches(v, key.NewBinding(key.WithKeys("y", "Y"))):
				m.scopeBlocked = false
				m.sending = true
				return m, m.sendCmdWith(true)
			case key.Matches(v, key.NewBinding(key.WithKeys("n", "N", "esc"))):
				m.scopeBlocked = false
				return m, nil
			}
			return m, nil
		}
		if m.editing {
			switch {
			case key.Matches(v, m.keymap.done):
				m.editing = false
				m.updateFocus()
				return m, nil
			case key.Matches(v, m.keymap.sendEdit):
				m.sending = true
				return m, m.sendCmd()
			case key.Matches(v, m.keymap.fieldNext):
				m.focusIdx = (m.focusIdx + 1) % 4
				m.updateFocus()
				return m, nil
			case key.Matches(v, m.keymap.fieldPrev):
				m.focusIdx = (m.focusIdx + 3) % 4
				m.updateFocus()
				return m, nil
			}
		} else {
			switch {
			case key.Matches(v, m.keymap.back):
				return m, func() tea.Msg { return backToListMsg{} }
			case key.Matches(v, m.keymap.next):
				m.focusIdx = (m.focusIdx + 1) % 5
				m.updateFocus()
				return m, nil
			case key.Matches(v, m.keymap.prev):
				m.focusIdx = (m.focusIdx + 4) % 5
				m.updateFocus()
				return m, nil
			case key.Matches(v, m.keymap.edit):
				if m.focusIdx < 4 {
					m.editing = true
					m.updateFocus()
				}
				return m, nil
			case key.Matches(v, m.keymap.pretty):
				m.prettyJSON = !m.prettyJSON
				if m.resp != nil {
					setRepeaterResponse(&m, m.resp, m.respErr)
				}
				return m, nil
			case key.Matches(v, m.keymap.redirect):
				m.followRedirects = !m.followRedirects
				if m.followRedirects {
					m.statusNote = "Follow redirects: ON"
				} else {
					m.statusNote = "Follow redirects: OFF"
				}
				return m, nil
			case key.Matches(v, m.keymap.copyCurl):
				scheme, host := "https", ""
				if m.flow != nil {
					scheme, host = m.flow.Scheme, m.flow.Host
				}
				curl := buildCurlFromParts(
					strings.TrimSpace(m.methodIn.Value()),
					strings.TrimSpace(m.urlIn.Value()),
					scheme, host,
					parseHeaders(m.headersIn.Value()),
					[]byte(m.bodyIn.Value()),
				)
				if err := copyToClipboard(curl); err != nil {
					m.statusNote = "Clipboard unavailable"
				} else {
					m.statusNote = "✓ Copied edited request as cURL"
				}
				return m, nil
			case key.Matches(v, m.keymap.send):
				m.sending = true
				return m, m.sendCmd()
			}
		}
	}

	if m.editing {
		return m.updateFocusedInput(mgs)
	}
	if m.focusIdx == 4 {
		var cmd tea.Cmd
		m.respView, cmd = m.respView.Update(mgs)
		return m, cmd
	}
	return m, nil
}

func (m RepeaterModel) sendCmd() tea.Cmd {
	return m.sendCmdWith(false)
}

// sendCmdWith builds the send command; override skips the scope check.
func (m RepeaterModel) sendCmdWith(override bool) tea.Cmd {
	return func() tea.Msg {
		return repeaterSendMsg{
			override: override,
			http2:    m.http2,
			flow:     m.flow,
			edits: repeater.Edits{
				Method:          strings.TrimSpace(m.methodIn.Value()),
				URL:             strings.TrimSpace(m.urlIn.Value()),
				Headers:         parseHeaders(m.headersIn.Value()),
				Body:            []byte(m.bodyIn.Value()),
				FollowRedirects: m.followRedirects,
			},
		}
	}
}

func (m RepeaterModel) updateFocusedInput(mgs tea.Msg) (RepeaterModel, tea.Cmd) {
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

func (m *RepeaterModel) updateFocus() {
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

func (m RepeaterModel) renderResponseHeader(activeStyle lipgloss.Style) string {
	var label string
	if m.focusIdx == 4 {
		label = activeStyle.Render("▶ Response")
	} else {
		label = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("Response")
	}
	if m.sending {
		return label + "  " + lipgloss.NewStyle().Foreground(lipgloss.Color(colYellow)).Bold(true).Render("● Sending...")
	}
	if m.resp != nil {
		meta := fmt.Sprintf("  %s  %s",
			renderStatusBadge(m.resp.StatusCode),
			lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(
				fmt.Sprintf("%dms · %s", m.respDuration.Milliseconds(), formatByteSize(len(m.resp.Body)))),
		)
		if m.timing != "" {
			meta += "\n" + lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(m.timing)
		}
		return label + meta
	}
	return label
}

func (m RepeaterModel) View() tea.View {
	width := max(40, m.width)
	height := max(16, m.height)

	activeStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205"))
	labelStyle := lipgloss.NewStyle().Width(10)

	modeBadge := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("[NORMAL]")
	if m.editing {
		modeBadge = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205")).Render("[INSERT]")
	}
	redirBadge := lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("redirects:off")
	if m.followRedirects {
		redirBadge = lipgloss.NewStyle().Foreground(lipgloss.Color(colYellow)).Render("redirects:ON")
	}
	prettyBadge := lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("json:raw")
	if m.prettyJSON {
		prettyBadge = lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen)).Render("json:pretty")
	}
	header := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render(" ◉ Repeater ") +
		modeBadge + "  " + redirBadge + "  " + prettyBadge
	if m.statusNote != "" {
		header += "  " + lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen)).Render(m.statusNote)
	}

	respLabel := m.renderResponseHeader(activeStyle)
	help := "NORMAL: j/k/tab move  i edit  enter/s/f5 send  R redirects  p pretty  y cURL  q back │ INSERT: esc normal  tab field  f5/ctrl+j send"
	footer := lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).MaxWidth(width).Render(help)

	// Side-by-side Burp/Caido split when terminal is wide enough (>= 96 cols).
	if width >= 96 {
		leftW := (width - 3) / 2
		rightW := width - leftW - 3
		innerH := max(10, height-4)
		headersH := clamp((innerH-5)/2, 4, max(4, innerH-9))
		bodyH := max(4, innerH-headersH-5)

		m.methodIn.SetWidth(max(8, leftW-12))
		m.urlIn.SetWidth(max(12, leftW-12))
		m.headersIn.SetWidth(max(16, leftW-2))
		m.headersIn.SetHeight(headersH)
		m.bodyIn.SetWidth(max(16, leftW-2))
		m.bodyIn.SetHeight(bodyH)

		m.respView.SetWidth(max(16, rightW-2))
		m.respView.SetHeight(max(6, innerH-2))

		leftPane := lipgloss.NewStyle().Width(leftW).Render(lipgloss.JoinVertical(lipgloss.Left,
			lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("Request"),
			m.renderFieldLabel(0, labelStyle, activeStyle, "Method:")+m.methodIn.View(),
			m.renderFieldLabel(1, labelStyle, activeStyle, "URL:")+m.urlIn.View(),
			m.renderFieldLabel(2, labelStyle, activeStyle, "Headers:")+"\n"+m.headersIn.View(),
			m.renderFieldLabel(3, labelStyle, activeStyle, "Body:")+"\n"+m.bodyIn.View(),
		))

		respContent := m.respView.View()
		if m.scopeBlocked {
			respContent = lipgloss.NewStyle().Foreground(lipgloss.Color(colRed)).Bold(true).Render("OUT OF SCOPE — press Y to send anyway, N to cancel")
		} else if m.resp == nil && m.respErr == nil && !m.sending {
			respContent = lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("(no response yet — press enter, s, F5, or ctrl+j to send)")
		}
		rightPane := lipgloss.NewStyle().Width(rightW).
			BorderLeft(true).BorderStyle(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colMuted)).
			PaddingLeft(1).
			Render(lipgloss.JoinVertical(lipgloss.Left, respLabel, respContent))

		body := lipgloss.JoinHorizontal(lipgloss.Top, leftPane, rightPane)
		s := lipgloss.JoinVertical(lipgloss.Left, header, body, footer)
		return tea.View{Content: s, AltScreen: true}
	}

	// Compact vertical fallback for narrow terminals.
	contentWidth := max(20, width-4)
	tallArea := max(6, height-9)
	headersHeight := clamp(tallArea/3, 4, max(4, tallArea-4))
	bodyHeight := max(4, tallArea-headersHeight)
	respHeight := max(3, height-(headersHeight+bodyHeight+8))

	m.methodIn.SetWidth(max(8, contentWidth-10))
	m.urlIn.SetWidth(max(12, contentWidth-10))
	m.headersIn.SetWidth(contentWidth)
	m.headersIn.SetHeight(headersHeight)
	m.bodyIn.SetWidth(contentWidth)
	m.bodyIn.SetHeight(bodyHeight)
	m.respView.SetWidth(contentWidth)
	m.respView.SetHeight(respHeight)

	respContent := m.respView.View()
	if m.scopeBlocked {
		respContent = lipgloss.NewStyle().Foreground(lipgloss.Color(colRed)).Bold(true).Render("OUT OF SCOPE — press Y to send anyway, N to cancel")
	} else if m.resp == nil && m.respErr == nil && !m.sending {
		respContent = "(no response yet — press enter, s, F5, or ctrl+j from normal mode to send)"
	}

	s := lipgloss.JoinVertical(lipgloss.Left,
		header,
		m.renderFieldLabel(0, labelStyle, activeStyle, "Method:")+m.methodIn.View(),
		m.renderFieldLabel(1, labelStyle, activeStyle, "URL:")+m.urlIn.View(),
		m.renderFieldLabel(2, labelStyle, activeStyle, "Headers:")+"\n"+m.headersIn.View(),
		m.renderFieldLabel(3, labelStyle, activeStyle, "Body:")+"\n"+m.bodyIn.View(),
		respLabel,
		respContent,
		footer,
	)
	return tea.View{Content: s, AltScreen: true}
}

func (m RepeaterModel) renderFieldLabel(idx int, base, active lipgloss.Style, label string) string {
	if m.focusIdx == idx {
		return active.Render("▶ " + strings.TrimSuffix(label, ":") + ":")
	}
	return base.Render(label)
}

// repeaterSendMsg signals the AppModel to send the replay request.
type repeaterSendMsg struct {
	flow     *model.Flow
	edits    repeater.Edits
	override bool
	http2    bool
	origin   string
}

// repeaterScopeBlockMsg is sent when the repeater target is out of scope.
type repeaterScopeBlockMsg struct {
	origin string
}

// repeaterResultMsg carries the replay response back to the TUI.
type repeaterResultMsg struct {
	resp     *model.Message
	err      error
	duration time.Duration
	timing   string
	flow     *model.Flow // recorded flow (engine sends only)
	origin   string
}

// currentEdits returns the request as currently edited.
func (m RepeaterModel) currentEdits() repeater.Edits {
	return repeater.Edits{
		Method:          strings.TrimSpace(m.methodIn.Value()),
		URL:             strings.TrimSpace(m.urlIn.Value()),
		Headers:         parseHeaders(m.headersIn.Value()),
		Body:            []byte(m.bodyIn.Value()),
		FollowRedirects: m.followRedirects,
	}
}

// loadRequest fills the editor from a request message.
func (m *RepeaterModel) loadRequest(r *model.Message) {
	if r == nil {
		return
	}
	m.methodIn.SetValue(r.Method)
	m.urlIn.SetValue(r.URL)
	m.headersIn.SetValue(renderHeaders(r.Headers))
	m.bodyIn.SetValue(string(r.Body))
}

func renderHeaders(h map[string][]string) string {
	return renderHeadersForEdit(h)
}

func parseHeaders(s string) map[string][]string {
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

func setRepeaterResponse(m *RepeaterModel, resp *model.Message, err error) {
	m.resp = resp
	m.respErr = err
	var b bytes.Buffer
	if err != nil {
		fmt.Fprintf(&b, "Replay error: %s\n", sanitizeForTUI(err.Error()))
		m.respView.SetContent(b.String())
		return
	}
	if resp == nil {
		m.respView.SetContent("Replay returned no response.")
		return
	}
	m.respView.SetContent(renderResponseBlock(resp, m.prettyJSON))
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
