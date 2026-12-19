package tui

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/table"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/query"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// colour palette — keep consistent across panes
const (
	colAccent = "39" // cyan-blue
	colGreen  = "34"
	colMuted  = "240"
	colRed    = "196"
	colOrange = "208"
	colYellow = "220"

	// maxHistoryFlows bounds in-memory flow retention in the TUI table so long
	// engagements do not grow RAM unboundedly (SQLite retains full history).
	maxHistoryFlows = 5000
)

// HistoryModel wraps the Burp/Caido-style HTTP History table + live split
// Request/Response inspector and real-time search filter.
type HistoryModel struct {
	id             string
	table          table.Model
	allFlows       []*model.Flow // bounded in-memory view of captured flows
	rows           []table.Row   // display-only filtered view
	selectedFlowID string        // persists across filter changes
	width          int
	height         int
	store          store.Store
	scopeMgr       *scope.Manager
	scopeFilter    bool   // true = only show in-scope flows
	activePreset   string // display name of active scope preset

	// Live search/filter bar ('/').
	searching   bool
	searchInput textinput.Model
	searchQuery string

	// Live split Request/Response preview pane ('v' to toggle, tab switches req/resp).
	showPreview bool
	previewTab  int // 0=request, 1=response (used when width < 100)

	// Inline preset picker state.
	pickingPreset bool
	presetList    []scope.Preset
	presetCursor  int
}

// historyColumns builds table columns that fit within width.
func historyColumns(width int) []table.Column {
	idW, methodW, hostW, pathW, statusW, sizeW, scopeW, timeW := 8, 6, 20, 0, 6, 6, 5, 6
	avail := width - 2 - (idW + methodW + hostW + statusW + sizeW + scopeW + timeW)
	if avail > 12 {
		pathW = avail
	} else if avail > 0 {
		hostW += avail
	}
	cols := []table.Column{
		{Title: "ID", Width: idW},
		{Title: "Method", Width: methodW},
		{Title: "Host", Width: max(10, hostW)},
	}
	if pathW > 0 {
		cols = append(cols, table.Column{Title: "Path", Width: pathW})
	}
	cols = append(cols,
		table.Column{Title: "Status", Width: statusW},
		table.Column{Title: "Size", Width: sizeW},
		table.Column{Title: "Scope", Width: scopeW},
		table.Column{Title: "Time", Width: timeW},
	)
	return cols
}

// NewHistoryModel creates a new HistoryModel. scopeFilter defaults to false
// (show all traffic) so the user sees everything immediately.
func NewHistoryModel(st store.Store, sc *scope.Manager, width, height int) *HistoryModel {
	cols := historyColumns(max(40, width))
	t := table.New(
		table.WithColumns(cols),
		table.WithFocused(true),
	)

	searchIn := textinput.New()
	searchIn.Prompt = "/ "
	searchIn.Placeholder = "filter host, path, method, or status (e.g. POST, 500, /api)"

	presetName := "Global"
	if sc != nil {
		presetName = sc.ActivePresetName()
	}

	m := &HistoryModel{
		id:           "history",
		table:        t,
		width:        width,
		height:       height,
		store:        st,
		scopeMgr:     sc,
		scopeFilter:  false,
		activePreset: presetName,
		searchInput:  searchIn,
		showPreview:  true,
	}
	m.setSize(width, height)
	m.reload()
	return m
}

func (m *HistoryModel) ID() string {
	if m.id == "" {
		return "history"
	}
	return m.id
}
func (m *HistoryModel) Title() string   { return "HTTP History" }
func (m *HistoryModel) Init() tea.Cmd   { return nil }
func (m *HistoryModel) IsEditing() bool { return m.pickingPreset || m.searching }
func (m *HistoryModel) HelpText() string {
	if m.searching {
		return "enter: apply filter  esc: clear & exit search"
	}
	return "⏎:detail /:search v:preview r:repeat y:cURL s:scope f:in-scope ?:help q:quit"
}

// StartSearch activates the live search/filter bar.
func (m *HistoryModel) StartSearch() tea.Cmd {
	m.searching = true
	m.searchInput.SetValue(m.searchQuery)
	m.searchInput.Focus()
	m.setSize(m.width, m.height)
	return textinput.Blink
}

// TogglePreview toggles the bottom Burp/Caido live Request/Response inspector.
func (m *HistoryModel) TogglePreview() {
	m.showPreview = !m.showPreview
	m.setSize(m.width, m.height)
}

func (m *HistoryModel) Update(mgs tea.Msg) (workspace.View, tea.Cmd) {
	switch v := mgs.(type) {
	case tea.PasteMsg:
		if m.searching {
			var cmd tea.Cmd
			m.searchInput, cmd = m.searchInput.Update(mgs)
			m.searchQuery = strings.TrimSpace(m.searchInput.Value())
			m.applyFilter()
			return m, cmd
		}
		return m, nil

	case tea.WindowSizeMsg:
		m.setSize(v.Width, v.Height)
		return m, nil

	case msg.FlowCompleted:
		m.addFlow(v.Flow)
		return m, nil

	case msg.ScopePresetChangedMsg:
		m.activePreset = v.PresetName
		m.applyFilter()
		return m, nil

	case tea.KeyPressMsg:
		if m.pickingPreset {
			return m.handlePresetPicker(v)
		}
		if m.searching {
			return m.handleSearchKey(v)
		}
		switch v.String() {
		case "/":
			return m, m.StartSearch()
		case "v":
			m.TogglePreview()
			return m, nil
		case "tab":
			if m.showPreview {
				m.previewTab = (m.previewTab + 1) % 2
				return m, nil
			}
		case "esc":
			if m.searchQuery != "" {
				m.searchQuery = ""
				m.searchInput.SetValue("")
				m.applyFilter()
				return m, nil
			}
		}
	}

	var cmd tea.Cmd
	m.table, cmd = m.table.Update(mgs)
	return m, cmd
}

func (m *HistoryModel) handleSearchKey(v tea.KeyPressMsg) (workspace.View, tea.Cmd) {
	switch v.String() {
	case "enter":
		m.searching = false
		m.searchInput.Blur()
		m.searchQuery = strings.TrimSpace(m.searchInput.Value())
		m.applyFilter()
		m.setSize(m.width, m.height)
		return m, nil
	case "esc":
		m.searching = false
		m.searchInput.Blur()
		m.searchQuery = ""
		m.searchInput.SetValue("")
		m.applyFilter()
		m.setSize(m.width, m.height)
		return m, nil
	default:
		var cmd tea.Cmd
		m.searchInput, cmd = m.searchInput.Update(v)
		m.searchQuery = strings.TrimSpace(m.searchInput.Value())
		m.applyFilter()
		return m, cmd
	}
}

func (m *HistoryModel) previewHeight() int {
	if !m.showPreview || m.height < 18 {
		return 0
	}
	h := m.height * 40 / 100
	if h < 6 {
		h = 6
	}
	if h > m.height-9 {
		h = max(0, m.height-9)
	}
	return h
}

func (m *HistoryModel) setSize(w, h int) {
	w = max(40, w)
	h = max(5, h)
	m.width = w
	m.height = h
	newCols := historyColumns(w)
	oldCols := m.table.Columns()
	changed := len(newCols) != len(oldCols)
	if !changed {
		for i, c := range newCols {
			if c.Width != oldCols[i].Width {
				changed = true
				break
			}
		}
	}
	if changed {
		m.table.SetRows(nil) // clear before column change to prevent panic
		m.table.SetColumns(newCols)
	}
	chrome := 3
	if m.searching || m.searchQuery != "" {
		chrome++
	}
	pH := m.previewHeight()
	m.table.SetWidth(w - 2)
	m.table.SetHeight(max(3, h-chrome-pH))
	m.searchInput.SetWidth(max(20, w-6))
	if changed {
		m.applyFilter()
	}
}

// handlePresetPicker handles keys while the inline preset picker is open.
func (m *HistoryModel) handlePresetPicker(v tea.KeyPressMsg) (workspace.View, tea.Cmd) {
	switch v.String() {
	case "esc", "q", "p":
		m.pickingPreset = false
	case "j", "down":
		if m.presetCursor < len(m.presetList) {
			m.presetCursor++
		}
	case "k", "up":
		if m.presetCursor > 0 {
			m.presetCursor--
		}
	case "enter", " ":
		var id, name string
		if m.presetCursor == 0 {
			id, name = "", "Global"
		} else if idx := m.presetCursor - 1; idx < len(m.presetList) {
			id = m.presetList[idx].ID
			name = m.presetList[idx].Name
		}
		m.pickingPreset = false
		m.activePreset = name
		if m.scopeMgr != nil {
			_ = m.scopeMgr.ActivatePreset(context.Background(), id)
			m.applyFilter()
		}
		return m, func() tea.Msg {
			return msg.ScopePresetChangedMsg{PresetID: id, PresetName: name}
		}
	}
	return m, nil
}

// OpenPresetPicker opens the inline preset picker overlay.
func (m *HistoryModel) OpenPresetPicker() {
	if m.scopeMgr == nil {
		return
	}
	m.presetList = m.scopeMgr.ListPresets()
	activeID := m.scopeMgr.ActivePresetID()
	m.presetCursor = 0
	for i, p := range m.presetList {
		if p.ID == activeID {
			m.presetCursor = i + 1
			break
		}
	}
	m.pickingPreset = true
}

// RefreshScopeBadges recalculates scope column and re-applies filter.
func (m *HistoryModel) RefreshScopeBadges(_ *scope.Manager) { m.applyFilter() }

// reload fetches persisted flows from store (capped to maxHistoryFlows) and applies filter.
func (m *HistoryModel) reload() {
	if m.store == nil {
		return
	}
	flows, err := m.store.ListFlows(context.Background())
	if err != nil {
		return
	}
	// Proxy history shows proxied traffic only; Repeater and extension
	// sends are in the Logger (8).
	proxied := flows[:0]
	for _, f := range flows {
		if f.EffectiveSource() == model.SourceProxy {
			proxied = append(proxied, f)
		}
	}
	flows = proxied
	if len(flows) > maxHistoryFlows {
		flows = flows[len(flows)-maxHistoryFlows:]
	}
	m.allFlows = flows
	m.applyFilter()
	if len(m.rows) > 0 {
		m.table.SetCursor(0)
	}
}

// ClearScreen clears only the in-memory display (screen), DB untouched.
func (m *HistoryModel) ClearScreen() {
	m.allFlows = nil
	m.rows = nil
	m.selectedFlowID = ""
	m.table.SetRows(nil)
	m.table.UpdateViewport()
	m.table.SetCursor(0)
}

// addFlow appends a single incoming flow (hot-path, called on every proxy event).
func (m *HistoryModel) addFlow(flow *model.Flow) {
	if flow == nil || flow.EffectiveSource() != model.SourceProxy {
		return
	}
	m.allFlows = append(m.allFlows, flow)
	if len(m.allFlows) > maxHistoryFlows {
		trimmed := make([]*model.Flow, maxHistoryFlows)
		copy(trimmed, m.allFlows[len(m.allFlows)-maxHistoryFlows:])
		m.allFlows = trimmed
		m.applyFilter()
		return
	}
	if m.matchesFilter(flow) {
		m.rows = append(m.rows, m.buildRow(flow))
		m.table.SetRows(m.rows)
		m.table.UpdateViewport()
	}
}

func (m *HistoryModel) matchesFilter(f *model.Flow) bool {
	if m.scopeFilter && !m.isInScope(f) {
		return false
	}
	if m.searchQuery == "" {
		return true
	}
	// Query language (host:x status:4xx body~"y" -ext:js); a query that does
	// not parse yet (mid-typing) falls back to the plain substring search.
	if looksLikeQuery(m.searchQuery) {
		if q, err := query.Parse(m.searchQuery); err == nil {
			return q.Match(f)
		}
	}
	q := strings.ToLower(m.searchQuery)
	if strings.Contains(strings.ToLower(f.Host), q) {
		return true
	}
	if f.Request != nil {
		if strings.Contains(strings.ToLower(f.Request.Method), q) ||
			strings.Contains(strings.ToLower(f.Request.URL), q) {
			return true
		}
	}
	if f.Response != nil && f.Response.StatusCode > 0 {
		if strings.Contains(strconv.Itoa(f.Response.StatusCode), q) {
			return true
		}
	}
	return false
}

// looksLikeQuery reports whether s uses query-language syntax rather than
// being a plain search word.
func looksLikeQuery(s string) bool {
	return strings.ContainsAny(s, ":~") || strings.HasPrefix(strings.TrimSpace(s), "-")
}

// applyFilter rebuilds display rows from allFlows.
func (m *HistoryModel) applyFilter() {
	m.rows = nil
	for _, f := range m.allFlows {
		if !m.matchesFilter(f) {
			continue
		}
		m.rows = append(m.rows, m.buildRow(f))
	}
	m.table.SetRows(m.rows)
	m.table.UpdateViewport()
}

func (m *HistoryModel) isInScope(f *model.Flow) bool {
	if m.scopeMgr != nil {
		return m.scopeMgr.HostStatus(f.Host) == model.ScopeInScope
	}
	return f.ScopeStatus == model.ScopeInScope
}

// statusColor maps HTTP status codes to terminal colour strings.
func statusColor(code int) string {
	switch {
	case code >= 500:
		return colRed
	case code >= 400:
		return colOrange
	case code >= 300:
		return colYellow
	case code >= 200:
		return colGreen
	default:
		return colMuted
	}
}

func (m *HistoryModel) buildRow(flow *model.Flow) table.Row {
	badge := "·"
	if m.scopeMgr != nil {
		switch m.scopeMgr.HostStatus(flow.Host) {
		case model.ScopeInScope:
			badge = "✓"
		case model.ScopeOutOfScope:
			badge = "✗"
		}
	} else {
		switch flow.ScopeStatus {
		case model.ScopeInScope:
			badge = "✓"
		case model.ScopeOutOfScope:
			badge = "✗"
		}
	}

	status, respSize := 0, 0
	path, method := "", ""
	if flow.Request != nil {
		method = flow.Request.Method
		path = compactPath(flow.Request.URL)
	}
	if flow.Response != nil {
		status = flow.Response.StatusCode
		respSize = len(flow.Response.Body)
	}

	statusStr := "—"
	if status > 0 {
		statusStr = strconv.Itoa(status)
	}

	cols := m.table.Columns()
	row := make(table.Row, 0, len(cols))
	for _, c := range cols {
		switch c.Title {
		case "ID":
			row = append(row, shortFlowID(flow.ID))
		case "Method":
			row = append(row, method)
		case "Host":
			row = append(row, truncate(flow.Host, c.Width))
		case "Path":
			row = append(row, truncate(path, c.Width))
		case "Status":
			row = append(row, statusStr)
		case "Size":
			row = append(row, formatByteSize(respSize))
		case "Scope":
			row = append(row, badge)
		case "Time":
			row = append(row, fmt.Sprintf("%dms", flow.Duration.Milliseconds()))
		}
	}
	return row
}

func truncate(s string, w int) string {
	if w <= 0 || len(s) <= w {
		return s
	}
	if w == 1 {
		return "…"
	}
	return s[:w-1] + "…"
}

func shortFlowID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[len(id)-8:]
}

// ── View ─────────────────────────────────────────────────────────────────────

func (m *HistoryModel) View() string {
	if m.pickingPreset {
		return m.renderHeaderBar() + "\n" + m.renderPresetPicker()
	}
	parts := []string{m.renderHeaderBar()}
	if m.searching {
		searchBar := lipgloss.NewStyle().
			Foreground(lipgloss.Color("255")).
			Background(lipgloss.Color("236")).
			Width(max(20, m.width-2)).
			Render(m.searchInput.View())
		parts = append(parts, searchBar)
	} else if m.searchQuery != "" {
		pill := lipgloss.NewStyle().
			Foreground(lipgloss.Color(colYellow)).
			Render(fmt.Sprintf(" / %s  (%d/%d matches — esc to clear)", m.searchQuery, len(m.rows), len(m.allFlows)))
		parts = append(parts, pill)
	}
	parts = append(parts, m.table.View())
	if pH := m.previewHeight(); pH > 0 {
		parts = append(parts, m.renderLivePreview(pH))
	}
	return strings.Join(parts, "\n")
}

func (m *HistoryModel) renderHeaderBar() string {
	total := len(m.allFlows)
	shown := len(m.rows)

	logoPart := renderLogoSmall() + lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(" │ ")
	presetPart := lipgloss.NewStyle().
		Foreground(lipgloss.Color(colAccent)).Bold(true).
		Render("⊙ " + m.activePreset)
	presetPart = logoPart + presetPart

	var filterPart string
	if m.scopeFilter {
		filterPart = lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen)).
			Render(fmt.Sprintf(" [in-scope: %d/%d]", shown, total))
	} else if m.searchQuery != "" {
		filterPart = lipgloss.NewStyle().Foreground(lipgloss.Color(colYellow)).
			Render(fmt.Sprintf(" [filtered: %d/%d]", shown, total))
	} else {
		filterPart = lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).
			Render(fmt.Sprintf(" [%d flows]", total))
	}

	previewTag := ""
	if m.showPreview {
		previewTag = lipgloss.NewStyle().Foreground(lipgloss.Color(colAccent)).Render(" [split]")
	}

	helpPart := lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).
		Render("  /:search f:scope v:split y:cURL r:repeat ?:help")

	return presetPart + filterPart + previewTag + helpPart
}

func (m *HistoryModel) renderLivePreview(height int) string {
	flow := m.SelectedFlow()
	w := max(36, m.width-2)
	borderStyle := lipgloss.NewStyle().
		BorderTop(true).
		BorderStyle(lipgloss.NormalBorder()).
		BorderForeground(lipgloss.Color(colMuted)).
		Width(w)

	if flow == nil {
		return borderStyle.Render(lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).
			Render(" Inspector — configure browser proxy to 127.0.0.1:8080 to capture HTTP/HTTPS traffic"))
	}

	maxLines := max(3, height-2)
	clipLines := func(s string, maxL, maxW int) string {
		lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
		if len(lines) > maxL {
			lines = append(lines[:maxL-1], lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("… press Enter for full view"))
		}
		for i, l := range lines {
			if lipgloss.Width(l) > maxW && maxW > 4 {
				// Use byte truncation only if plain, or let lipgloss MaxWidth handle ANSI safely.
				lines[i] = lipgloss.NewStyle().MaxWidth(maxW).Render(l)
			}
		}
		return strings.Join(lines, "\n")
	}

	// Wide terminal: Burp/Caido side-by-side Request | Response preview.
	if w >= 96 {
		colW := (w - 3) / 2
		reqTitle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("Request")
		respTitle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("Response")
		if flow.Response != nil {
			respTitle += "  " + renderStatusBadge(flow.Response.StatusCode) +
				lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(
					fmt.Sprintf("  %dms · %s", flow.Duration.Milliseconds(), formatByteSize(len(flow.Response.Body))))
		}
		left := lipgloss.NewStyle().Width(colW).Render(reqTitle + "\n" + clipLines(renderRequestBlock(flow.Request, true), maxLines, colW))
		right := lipgloss.NewStyle().Width(colW).
			BorderLeft(true).BorderStyle(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(colMuted)).
			PaddingLeft(1).
			Render(respTitle + "\n" + clipLines(renderResponseBlock(flow.Response, true), maxLines, colW-2))
		return borderStyle.Render(lipgloss.JoinHorizontal(lipgloss.Top, left, right))
	}

	// Narrow terminal: tabbed Request / Response preview (Tab to toggle).
	reqLabel := " Request "
	respLabel := " Response "
	var body string
	if m.previewTab == 0 {
		reqLabel = lipgloss.NewStyle().Bold(true).Background(lipgloss.Color(colAccent)).Foreground(lipgloss.Color("255")).Render(reqLabel)
		respLabel = lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(respLabel)
		body = clipLines(renderRequestBlock(flow.Request, true), maxLines, w)
	} else {
		reqLabel = lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(reqLabel)
		respLabel = lipgloss.NewStyle().Bold(true).Background(lipgloss.Color(colAccent)).Foreground(lipgloss.Color("255")).Render(respLabel)
		body = clipLines(renderResponseBlock(flow.Response, true), maxLines, w)
	}
	hint := lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("  (tab: switch  v: hide)")
	return borderStyle.Render(reqLabel + respLabel + hint + "\n" + body)
}

func (m *HistoryModel) renderPresetPicker() string {
	var b strings.Builder
	b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).
		Render("  Switch Scope Preset") + "\n\n")

	active := ""
	if m.scopeMgr != nil {
		active = m.scopeMgr.ActivePresetID()
	}

	drawRow := func(idx int, label string, id string) {
		cursor := "  "
		if m.presetCursor == idx {
			cursor = lipgloss.NewStyle().Foreground(lipgloss.Color(colAccent)).Render("▶ ")
		}
		mark := ""
		if id == active {
			mark = lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen)).Render(" ●")
		}
		b.WriteString(cursor + label + mark + "\n")
	}

	drawRow(0, "Global (all rules)", "")
	for i, p := range m.presetList {
		drawRow(i+1, p.Name, p.ID)
	}

	b.WriteString("\n" + lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).
		Render("  j/k:move  enter:select  esc:cancel"))
	return b.String()
}

// ── Resize / Focus ────────────────────────────────────────────────────────────

func (m *HistoryModel) Focus() {}
func (m *HistoryModel) Blur()  {}

func (m *HistoryModel) Resize(w, h int) {
	m.setSize(w, h)
}

// ── SelectedFlow ──────────────────────────────────────────────────────────────

// SelectedFlow returns the currently highlighted flow.
// Falls back through: table row → persisted ID → first visible row → first flow.
func (m *HistoryModel) SelectedFlow() *model.Flow {
	if row := m.table.SelectedRow(); row != nil && len(row) > 0 {
		sid := row[0]
		for _, f := range m.allFlows {
			if shortFlowID(f.ID) == sid {
				m.selectedFlowID = f.ID
				return f
			}
		}
	}
	if m.selectedFlowID != "" {
		for _, f := range m.allFlows {
			if f.ID == m.selectedFlowID {
				return f
			}
		}
	}
	if len(m.rows) > 0 {
		sid := m.rows[0][0]
		for _, f := range m.allFlows {
			if shortFlowID(f.ID) == sid {
				m.selectedFlowID = f.ID
				return f
			}
		}
	}
	if len(m.allFlows) > 0 {
		m.selectedFlowID = m.allFlows[0].ID
		return m.allFlows[0]
	}
	return nil
}
