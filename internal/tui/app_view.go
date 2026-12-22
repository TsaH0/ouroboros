package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/workspace"
)

// View draws the top bar, the panes, and any overlay on top.
func (m *AppModel) View() tea.View {
	return tea.View{Content: m.render(), AltScreen: true}
}

func (m *AppModel) render() string {
	switch {
	case !m.ready:
		return "Loading..."
	case m.showHelp:
		return m.renderHelpOverlay()
	case m.confirmWipe:
		return m.renderConfirmWipe()
	case m.projectPicker:
		return m.renderProjectPicker()
	case m.creatingProject:
		return m.renderNewProjectPrompt()
	}

	m.syncStatusBar()
	content := m.ws.View()
	switch {
	case m.commandMode:
		palette := stTitle.Render("Command palette") + stMuted.Render("  type to filter · ↑/↓ · enter · esc") + "\n" + m.renderPalette()
		content = m.overlayBox(content, modalBox(palette, min(max(40, m.width-8), 100)))
		content = replaceLastLine(content, stBar.Foreground(lipgloss.Color("255")).Width(m.width).Render(":"+m.commandInput.View()))
	case m.toast != "":
		content = replaceLastLine(content, stBar.Foreground(lipgloss.Color(colGreen)).Bold(true).Width(m.width).
			Render(truncate(" "+sanitizeForTUI(m.toast), m.width)))
	}
	if m.floating != nil {
		w, h := m.floatingSize()
		content = m.overlayBox(content, lipgloss.NewStyle().Width(w).Height(h).
			Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(colAccent)).Render(m.floating.View()))
	}
	if m.sendTo != nil {
		content = m.overlayBox(content, modalBox(m.renderSendTo(), 62))
	}
	return m.renderTopBar() + "\n" + content
}

func replaceLastLine(content, line string) string {
	return content[:strings.LastIndexByte(content, '\n')+1] + line
}

// overlayBox centers box over the pane area of content (keeping the last
// two lines, help and status bars, intact).
func (m *AppModel) overlayBox(content, box string) string {
	lines := strings.Split(content, "\n")
	area := lines[:max(0, len(lines)-2)]
	overlay := lipgloss.Place(m.width, max(1, m.height-2), lipgloss.Center, lipgloss.Center, box)
	for i, line := range strings.Split(overlay, "\n") {
		if i < len(area) && strings.TrimSpace(line) != "" {
			area[i] = line
		}
	}
	return strings.Join(lines, "\n")
}

func modalBox(s string, w int) string {
	return lipgloss.NewStyle().Width(w).Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(colAccent)).Padding(0, 1).Render(s)
}

func (m *AppModel) syncStatusBar() {
	if m.ws == nil {
		return
	}
	scopeInfo := "all hosts"
	if m.scopeMgr != nil {
		scopeInfo = fmt.Sprintf("%s (%d rules)", m.scopeMgr.ActivePresetName(), len(m.scopeMgr.Rules()))
	}
	m.ws.SetStatus(workspace.StatusBar{ProxyStatus: m.proxyLabel(), ScopeInfo: scopeInfo})
}

func (m *AppModel) proxyLabel() string {
	if m.proxyAddr == "" {
		return "off"
	}
	return m.proxyAddr
}

func (m *AppModel) renderTopBar() string {
	focusedTitle := ""
	if v := m.focusedView(); v != nil {
		focusedTitle = v.Title()
	}
	narrow := m.width < 140 // shorten labels so the proxy address stays visible
	left := stTab.Render(" ◈ OUROBOROS ") + " "
	for _, slot := range workspaceSlots {
		name := slot.name
		switch {
		case slot.title == "Intercept":
			if m.interceptModel != nil && m.interceptModel.Len() > 0 {
				name = fmt.Sprintf("%s(%d)", name, m.interceptModel.Len())
			}
		case narrow:
			name = name[:min(len(name), 4)]
		}
		style := stTabIdle
		if focusedTitle == slot.title {
			style = stSel
		}
		left += style.Render(fmt.Sprintf(" %s %s ", slot.key, name))
	}

	right := ""
	if m.activeProject != "" {
		right = stTitle.Render("proj:"+m.activeProject) + " "
	}
	alert := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color(colRed))
	if badge := m.fuzz.badge(); badge != "" {
		right += alert.Render(" "+badge+" ") + " "
	}
	switch {
	case m.interceptEnabled && narrow:
		right += alert.Render(" ● ON ")
	case m.interceptEnabled:
		right += alert.Render(" ● INTERCEPT ON ")
	case !narrow:
		right += stMuted.Render("○ intercept off")
	}
	right += " " + stTabIdle.Render(m.proxyLabel()+" ")

	gap := max(1, m.width-lipgloss.Width(left)-lipgloss.Width(right))
	// The bar must stay one line high or it pushes the panes off the screen.
	bar := truncate(left+strings.Repeat(" ", gap)+right, m.width)
	return lipgloss.NewStyle().Width(m.width).Background(lipgloss.Color("235")).Render(bar)
}

func (m *AppModel) renderConfirmWipe() string {
	return "\n" + stErr.Bold(true).Render("  ⚠  Wipe all HTTP history?") + "\n\n" +
		stMuted.Render("  This deletes every stored flow, WebSocket frame and analysis. Findings are kept.") + "\n" +
		stMuted.Render("  Use C (clear) to clear only the screen.") + "\n\n" +
		stStrong.Render("  y: confirm wipe   n/esc: cancel")
}

// helpSection is one block of the keyboard reference.
type helpSection struct {
	title string
	rows  [][2]string
}

var helpSections = []helpSection{
	{"Navigation & Workspaces", [][2]string{
		{"1 … 9", "Target · Proxy · Repeater · Intercept · Issues · Decoder · Comparer · Logger · Scope"},
		{"0", "Open another HTTP History pane"},
		{"Ctrl+P or :", "Command palette (recon, websockets, sequencer, match-replace, options, …)"},
		{"Ctrl+S", "Send selected flow to Repeater / Fuzzer / Comparer / Decoder / Sequencer / extension"},
		{"Ctrl+E", "Edit the selected request (or paused request/response) in $EDITOR"},
		{"I / z", "Inspector for the selected flow / zoom the focused pane"},
		{"Ctrl+h/j/k/l", "Move focus between split panes"},
		{"Ctrl+w s / v", "Horizontal / vertical split; Ctrl+w c close; Ctrl+w o only"},
	}},
	{"HTTP History", [][2]string{
		{"j / k", "Move selection (updates the live Request/Response preview)"},
		{"/", "Filter: text, or a query such as host:api status:4xx body~\"token\" -ext:js"},
		{"v / tab", "Toggle the preview / switch it between Request and Response"},
		{"Enter", "Open the flow viewer"},
		{"r / w", "Send to Repeater / show the WebSocket frames of the flow"},
		{"y", "Copy as a shell-safe cURL command"},
		{"s / f / p", "Toggle host scope / show in-scope only / switch scope preset"},
		{"C / D", "Clear the screen (keeps the database) / wipe stored history (asks first)"},
	}},
	{"Flow viewer & WebSockets", [][2]string{
		{"tab", "Show both, request only, or response only"},
		{"m / M, ← / →", "View mode: Pretty, Raw, Headers, Params, Hex (p: pretty/raw)"},
		{"a / x / /", "WebSockets: all connections / text, hex, protobuf / filter frames"},
		{"e", "WebSockets: edit the message and send it on a new connection"},
	}},
	{"Intercept & Repeater", [][2]string{
		{"T", "Toggle request interception (responses: :options)"},
		{"e / f / d", "Edit / forward / drop the paused request"},
		{"i / esc", "Enter / leave INSERT mode"},
		{"enter / s / F5", "Send from Repeater (F5 or Ctrl+J in INSERT mode)"},
		{"R / p / y", "Follow redirects / pretty JSON / copy cURL"},
		{"[ ] t X", "Repeater tabs: previous / next / new / close"},
		{"< > H", "Repeater: step through send history / toggle HTTP/2"},
	}},
	{"Issues (5)", [][2]string{
		{"/", "Filter by text, host:… or status:open|confirmed|fp"},
		{"s", "Minimum severity"},
		{"enter / n", "Open the flow / write a note"},
		{"c / x / o", "Confirm / false positive / reopen"},
		{"e", "Export the shown issues as a report"},
	}},
	{"Fuzzer (^s f, or :fuzzer)", [][2]string{
		{"m / M", "Mark the next value / remove the mark (ctrl+t types § while editing)"},
		{"enter / F5", "Start, after asking"},
		{"space / x / b", "Pause or resume / stop / switch between setup and results"},
		{"o / d", "Sort / show only responses that differ from the baseline"},
		{"enter / c / S", "Open / compare with the baseline / save the response to history"},
	}},
	{"Projects & Commands", [][2]string{
		{"N / P", "New project / switch project"},
		{":w / :e / :ls", "Save / load / list projects"},
		{":clear / :wipe", "Clear the screen / wipe stored history; :q quit"},
	}},
}

func helpLines() []string {
	var lines []string
	for _, s := range helpSections {
		lines = append(lines, "", "  "+stWarn.Bold(true).Render(s.title))
		for _, r := range s.rows {
			lines = append(lines, "    "+stStrong.Render(padRight(r[0], 16))+" "+r[1])
		}
	}
	return lines
}

// helpHeight is the number of help lines that fit between title and footer.
func (m *AppModel) helpHeight() int { return max(m.height-3, 1) }

func (m *AppModel) scrollHelp(delta int) {
	m.helpScroll = clamp(m.helpScroll+delta, 0, max(len(helpLines())-m.helpHeight(), 0))
}

func (m *AppModel) renderHelpOverlay() string {
	lines, footer := helpLines(), "Press ?, esc, or q to close"
	if m.height > 0 && len(lines) > m.helpHeight() {
		start := clamp(m.helpScroll, 0, len(lines)-m.helpHeight())
		end := start + m.helpHeight()
		footer += fmt.Sprintf("  j/k, pgup/pgdn: scroll (%d-%d of %d)", start+1, end, len(lines))
		lines = lines[start:end]
	}
	out := []string{stTitle.Render("  ◈ Ouroboros — Keyboard Reference")}
	out = append(out, lines...)
	out = append(out, "", "  "+stMuted.Render(footer))
	if m.width > 0 {
		for i := range out {
			out[i] = truncate(out[i], m.width)
		}
	}
	return strings.Join(out, "\n")
}
