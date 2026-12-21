package tui

import (
	"fmt"
	"maps"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/httpenc"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
)

// RepeaterModel shows a Burp/Caido-style side-by-side request editor and
// response viewer (stacked vertically on narrow terminals).
type RepeaterModel struct {
	requestEditor
	flow            *model.Flow
	respView        viewport.Model
	keymap          repeaterKeyMap
	resp            *model.Message
	respTruncated   bool // the response was cut at the size limit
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
	editing         bool // vim-style insert mode for the selected request field
	scopeBlocked    bool // true when out-of-scope and awaiting confirmation
}

// focusResponse is the focusIdx of the response, after the editor's fields.
const focusResponse = fieldCount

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
	var req *model.Message
	if flow != nil {
		req = flow.Request
		if flow.State != model.FlowIntercepted { // a paused request is forwarded as it is
			req = withReadableEncodings(req)
		}
	}
	respView := viewport.New(viewport.WithWidth(max(20, width/2-4)), viewport.WithHeight(max(5, height-6)))
	respView.SoftWrap = true

	m := RepeaterModel{
		requestEditor: newRequestEditor(req, flow.HasTag(model.TagRequestTruncated)),
		flow:          flow,
		respView:      respView,
		prettyJSON:    true,
		width:         width,
		height:        height,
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
	return m
}

// withReadableEncodings returns req asking only for encodings that can be
// decoded here, as the proxy does. req itself is left alone.
func withReadableEncodings(req *model.Message) *model.Message {
	if req == nil {
		return nil
	}
	out := *req
	out.Headers = maps.Clone(req.Headers)
	for name, values := range out.Headers {
		if strings.EqualFold(name, "Accept-Encoding") {
			out.Headers[name] = []string{httpenc.FilterAccept(strings.Join(values, ", "))}
		}
	}
	return &out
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
		m.setResponse(v.resp, v.err, v.flow.HasTag(model.TagResponseTruncated))
		return m, nil
	case repeaterScopeBlockMsg:
		m.sending = false
		m.scopeBlocked = true
		return m, nil
	case tea.PasteMsg:
		if m.editing {
			return m, m.updateField(mgs)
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
				m.blur()
				return m, nil
			case key.Matches(v, m.keymap.sendEdit):
				return m.send()
			case key.Matches(v, m.keymap.fieldNext):
				m.focusIdx = (m.focusIdx + 1) % fieldCount
				m.focusField()
				return m, nil
			case key.Matches(v, m.keymap.fieldPrev):
				m.focusIdx = (m.focusIdx + fieldCount - 1) % fieldCount
				m.focusField()
				return m, nil
			}
		} else {
			switch {
			case key.Matches(v, m.keymap.back):
				return m, func() tea.Msg { return backToListMsg{} }
			case key.Matches(v, m.keymap.next):
				m.focusIdx = (m.focusIdx + 1) % (focusResponse + 1)
				return m, nil
			case key.Matches(v, m.keymap.prev):
				m.focusIdx = (m.focusIdx + focusResponse) % (focusResponse + 1)
				return m, nil
			case key.Matches(v, m.keymap.edit):
				if m.focusIdx < focusResponse {
					m.editing = true
					m.focusField()
				}
				return m, nil
			case key.Matches(v, m.keymap.pretty):
				m.prettyJSON = !m.prettyJSON
				if m.resp != nil {
					m.setResponse(m.resp, m.respErr, m.respTruncated)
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
				e := m.edits()
				m.statusNote = copyCurlNote(buildCurlFromParts(e.Method, e.URL, scheme, host, e.Headers, e.Body))
				return m, nil
			case key.Matches(v, m.keymap.send):
				return m.send()
			}
		}
	}

	if m.editing {
		return m, m.updateField(mgs)
	}
	if m.focusIdx == focusResponse {
		var cmd tea.Cmd
		m.respView, cmd = m.respView.Update(mgs)
		return m, cmd
	}
	return m, nil
}

// send starts a send, one at a time.
func (m RepeaterModel) send() (RepeaterModel, tea.Cmd) {
	if m.sending {
		return m, nil
	}
	m.sending = true
	return m, m.sendCmdWith(false)
}

// sendCmdWith builds the send command; override skips the scope check.
func (m RepeaterModel) sendCmdWith(override bool) tea.Cmd {
	send := repeaterSendMsg{override: override, http2: m.http2, flow: m.flow, edits: m.currentEdits()}
	return func() tea.Msg { return send }
}

func (m RepeaterModel) renderResponseHeader(activeStyle lipgloss.Style) string {
	var label string
	if m.focusIdx == focusResponse {
		label = activeStyle.Render("▶ Response")
	} else {
		label = stTitle.Render("Response")
	}
	if m.sending {
		return label + "  " + lipgloss.NewStyle().Foreground(lipgloss.Color(colYellow)).Bold(true).Render("● Sending...")
	}
	if m.resp != nil {
		meta := fmt.Sprintf("  %s  %s",
			renderStatusBadge(m.resp.StatusCode),
			stMuted.Render(
				fmt.Sprintf("%dms · %s", m.respDuration.Milliseconds(), formatByteSize(len(m.resp.Body)))),
		)
		if m.respTruncated {
			meta += stWarn.Render("  truncated")
		}
		if m.timing != "" {
			meta += "\n" + stMuted.Render(m.timing)
		}
		return label + meta
	}
	return label
}

func (m RepeaterModel) View() tea.View {
	width := max(40, m.width)
	height := max(16, m.height)

	activeStyle := stInsert

	modeBadge := stTitle.Render("[NORMAL]")
	if m.editing {
		modeBadge = stInsert.Render("[INSERT]")
	}
	redirBadge := stMuted.Render("redirects:off")
	if m.followRedirects {
		redirBadge = lipgloss.NewStyle().Foreground(lipgloss.Color(colYellow)).Render("redirects:ON")
	}
	prettyBadge := stMuted.Render("json:raw")
	if m.prettyJSON {
		prettyBadge = lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen)).Render("json:pretty")
	}
	header := stTitle.Render(" ◉ Repeater ") +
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
			stTitle.Render("Request"),
			m.fieldLabel(fieldMethod)+m.methodIn.View(),
			m.fieldLabel(fieldURL)+m.urlIn.View(),
			m.fieldLabel(fieldHeaders)+"\n"+m.headersIn.View(),
			m.fieldLabel(fieldBody)+"\n"+m.bodyIn.View(),
		))

		respContent := m.respView.View()
		if m.scopeBlocked {
			respContent = lipgloss.NewStyle().Foreground(lipgloss.Color(colRed)).Bold(true).Render("OUT OF SCOPE — press Y to send anyway, N to cancel")
		} else if m.resp == nil && m.respErr == nil && !m.sending {
			respContent = stMuted.Render("(no response yet — press enter, s, F5, or ctrl+j to send)")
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
		m.fieldLabel(fieldMethod)+m.methodIn.View(),
		m.fieldLabel(fieldURL)+m.urlIn.View(),
		m.fieldLabel(fieldHeaders)+"\n"+m.headersIn.View(),
		m.fieldLabel(fieldBody)+"\n"+m.bodyIn.View(),
		respLabel,
		respContent,
		footer,
	)
	return tea.View{Content: s, AltScreen: true}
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
func (m *RepeaterModel) currentEdits() repeater.Edits {
	e := m.edits()
	e.FollowRedirects = m.followRedirects
	return e
}

// setResponse shows the outcome of a send.
func (m *RepeaterModel) setResponse(resp *model.Message, err error, truncated bool) {
	m.resp, m.respErr, m.respTruncated = resp, err, truncated
	switch {
	case err != nil:
		m.respView.SetContent("Replay error: " + sanitizeForTUI(err.Error()))
	case resp == nil:
		m.respView.SetContent("Replay returned no response.")
	default:
		m.respView.SetContent(renderResponseBlock(resp, bodyOptions{pretty: m.prettyJSON, limit: viewerBodyLimit}))
	}
}
