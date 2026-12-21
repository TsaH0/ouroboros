package tui

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/table"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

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
	allFlows       []*model.Flow // newest flows, metadata only (Partial)
	visible        []*model.Flow // allFlows that pass the filter
	rows           []table.Row   // one row per visible flow
	selectedFlowID string        // keeps the selection across filter changes
	loaded         *model.Flow   // selected flow with headers and bodies
	loadErr        error         // last failure to read the store
	preview        previewCache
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
	filter      *query.Query // parsed searchQuery; nil = plain substring search
	// Full-text terms (body~ …) are looked up in the store when the query is
	// confirmed. textIDs collects the matches of textQuery, including flows
	// that finish meanwhile; it is complete once textReady is set.
	textQuery string
	textIDs   map[string]bool
	textReady bool

	// Live split Request/Response preview pane ('v' to toggle, tab switches req/resp).
	showPreview bool
	previewTab  int // 0=request, 1=response (used when width < 100)

	// Inline preset picker state.
	pickingPreset bool
	presetList    []scope.Preset
	presetCursor  int
}

// previewCache holds the last rendered preview: View runs on every event, and
// formatting a body each time is wasteful.
type previewCache struct {
	flow          *model.Flow
	tab           int
	width, height int
	out           string
}

// textSearchMsg carries the flow IDs matching a full-text history query.
type textSearchMsg struct {
	historyID string
	query     string
	ids       map[string]bool
	err       error
}

// cellPadding is the horizontal padding the table adds to every cell.
const cellPadding = 2

// minPathWidth is the narrowest useful Path column.
const minPathWidth = 16

// historyColumns builds table columns that fit within width. Path takes the
// spare room; on narrow panes it is kept in preference to Time, Scope and ID.
func historyColumns(width int) []table.Column {
	cols := []table.Column{
		{Title: "ID", Width: 8},
		{Title: "Method", Width: 6},
		{Title: "Host", Width: 20},
		{Title: "Path"},
		{Title: "Status", Width: 6},
		{Title: "Size", Width: 7},
		{Title: "Scope", Width: 5},
		{Title: "Time", Width: 7},
	}
	spare := func() int {
		n := width - 2
		for _, c := range cols {
			n -= c.Width + cellPadding
		}
		return n
	}
	for _, title := range []string{"Time", "Scope", "ID"} {
		if spare() >= minPathWidth {
			break
		}
		cols = slices.DeleteFunc(cols, func(c table.Column) bool { return c.Title == title })
	}
	path := slices.IndexFunc(cols, func(c table.Column) bool { return c.Title == "Path" })
	cols[path].Width = max(spare(), 8)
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
	return "⏎:detail /:search v:preview r:repeat w:websocket y:cURL s:scope f:in-scope ?:help q:quit"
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

// ToggleScopeFilter switches between all flows and in-scope flows only.
func (m *HistoryModel) ToggleScopeFilter() {
	m.scopeFilter = !m.scopeFilter
	m.applyFilter()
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

	case textSearchMsg:
		if v.historyID != m.ID() || v.query != m.textQuery {
			return m, nil // the query changed while the search ran
		}
		m.loadErr = v.err
		if v.err == nil {
			maps.Copy(m.textIDs, v.ids)
			m.textReady = true
		}
		m.applyFilter()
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
				m.clearSearch()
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
		return m, m.startTextSearch()
	case "esc":
		m.searching = false
		m.searchInput.Blur()
		m.clearSearch()
		return m, nil
	default:
		var cmd tea.Cmd
		m.searchInput, cmd = m.searchInput.Update(v)
		m.searchQuery = strings.TrimSpace(m.searchInput.Value())
		m.applyFilter()
		return m, cmd
	}
}

func (m *HistoryModel) clearSearch() {
	m.searchQuery = ""
	m.searchInput.SetValue("")
	m.applyFilter()
	m.setSize(m.width, m.height)
}

// startTextSearch looks up the full-text terms of the confirmed query in the
// store, off the UI goroutine. The result arrives as a textSearchMsg.
func (m *HistoryModel) startTextSearch() tea.Cmd {
	m.textQuery, m.textIDs, m.textReady = m.searchQuery, map[string]bool{}, false
	if m.store == nil || !m.filter.HasText() || len(m.allFlows) == 0 {
		return nil
	}
	st, q, id, text, oldest := m.store, m.filter, m.ID(), m.searchQuery, m.allFlows[0].ID
	return func() tea.Msg {
		res := textSearchMsg{historyID: id, query: text, ids: map[string]bool{}}
		fq := store.FlowQuery{Filter: q, Limit: maxHistoryFlows}
		for {
			page, err := st.QueryFlows(context.Background(), fq)
			if err != nil {
				res.err = fmt.Errorf("search history: %w", err)
				return res
			}
			for _, f := range page.Flows {
				res.ids[f.ID] = true
			}
			if page.Next == "" || page.Next < oldest {
				return res
			}
			fq.Cursor = page.Next
		}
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
	case "enter", "space":
		var id, name string
		if m.presetCursor == 0 {
			id, name = "", "Global"
		} else if idx := m.presetCursor - 1; idx < len(m.presetList) {
			id = m.presetList[idx].ID
			name = m.presetList[idx].Name
		}
		m.pickingPreset = false
		if m.scopeMgr != nil {
			if err := m.scopeMgr.ActivatePreset(context.Background(), id); err != nil {
				return m, toast("✗ Scope preset: %v", err)
			}
		}
		m.activePreset = name
		m.applyFilter()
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

// RefreshScopeBadges recalculates the scope column and re-applies the filter.
func (m *HistoryModel) RefreshScopeBadges() { m.applyFilter() }

// reload lists the newest persisted flows and applies the filter.
func (m *HistoryModel) reload() {
	if m.store == nil {
		return
	}
	flows, err := m.store.ListRecentFlows(context.Background(), maxHistoryFlows)
	if err != nil {
		m.loadErr = fmt.Errorf("load history: %w", err)
		return
	}
	// Proxy history shows proxied traffic only; Repeater and extension
	// sends are in the Logger (8).
	m.allFlows = slices.DeleteFunc(flows, func(f *model.Flow) bool {
		return f.EffectiveSource() != model.SourceProxy
	})
	m.loadErr = nil
	m.applyFilter()
}

// ClearScreen clears the display; the database is untouched.
func (m *HistoryModel) ClearScreen() {
	m.allFlows, m.loaded, m.selectedFlowID = nil, nil, ""
	m.applyFilter()
}

// addFlow shows a finished flow (hot path: called for every proxied flow).
// Only its metadata is kept; headers and bodies are read back on selection.
func (m *HistoryModel) addFlow(flow *model.Flow) {
	if flow == nil || flow.EffectiveSource() != model.SourceProxy {
		return
	}
	row := model.Summarize(flow).PartialFlow()
	if m.textIDs != nil && m.filter != nil && m.filter.Match(flow) {
		m.textIDs[flow.ID] = true
	}
	// A flow listed while it was still in progress is updated in place.
	for i := len(m.allFlows) - 1; i >= 0; i-- {
		if m.allFlows[i].ID == flow.ID {
			m.allFlows[i] = row
			if m.loaded != nil && m.loaded.ID == flow.ID {
				m.loaded = nil
			}
			m.applyFilter()
			return
		}
		if m.allFlows[i].ID < flow.ID {
			break // IDs sort by start time: nothing older can match
		}
	}
	m.allFlows = append(m.allFlows, row)
	if n := len(m.allFlows) - maxHistoryFlows; n > 0 {
		m.allFlows = slices.Delete(m.allFlows, 0, n)
		m.applyFilter()
		return
	}
	if m.matchesFilter(row) {
		m.visible = append(m.visible, row)
		m.rows = append(m.rows, m.buildRow(row))
		m.table.SetRows(m.rows)
	}
}

// matchesFilter reports whether a (partial) flow passes the scope filter and
// the search. Full-text terms only count once their lookup has finished.
func (m *HistoryModel) matchesFilter(f *model.Flow) bool {
	if m.scopeFilter && !m.isInScope(f) {
		return false
	}
	if m.searchQuery == "" {
		return true
	}
	if m.filter != nil {
		if m.textReady {
			return m.textIDs[f.ID]
		}
		return m.filter.MatchSummary(f.Summary)
	}
	q := strings.ToLower(m.searchQuery)
	return strings.Contains(strings.ToLower(f.Host), q) ||
		strings.Contains(strings.ToLower(f.Summary.Method), q) ||
		strings.Contains(strings.ToLower(f.Summary.URL), q) ||
		f.Summary.Status > 0 && strings.Contains(strconv.Itoa(f.Summary.Status), q)
}

// looksLikeQuery reports whether s uses query-language syntax rather than
// being a plain search word.
func looksLikeQuery(s string) bool {
	return strings.ContainsAny(s, ":~") || strings.HasPrefix(strings.TrimSpace(s), "-")
}

// parseFilter parses the query language (host:x status:4xx body~"y" -ext:js).
// A query that does not parse yet (mid-typing) falls back to substring search.
func (m *HistoryModel) parseFilter() {
	m.filter = nil
	if looksLikeQuery(m.searchQuery) {
		if q, err := query.Parse(m.searchQuery); err == nil {
			m.filter = q
		}
	}
	if m.searchQuery != m.textQuery {
		m.textQuery, m.textIDs, m.textReady = "", nil, false
	}
}

// applyFilter rebuilds the visible rows from allFlows, keeping the selection.
func (m *HistoryModel) applyFilter() {
	m.parseFilter()
	m.rows, m.visible = nil, nil
	cursor := 0
	for _, f := range m.allFlows {
		if !m.matchesFilter(f) {
			continue
		}
		if f.ID == m.selectedFlowID {
			cursor = len(m.visible)
		}
		m.visible = append(m.visible, f)
		m.rows = append(m.rows, m.buildRow(f))
	}
	m.table.SetRows(m.rows)
	m.table.SetCursor(cursor)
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

	sum := flow.Summary
	statusStr := "—"
	if sum.Status > 0 {
		statusStr = strconv.Itoa(sum.Status)
	}

	cols := m.table.Columns()
	row := make(table.Row, 0, len(cols))
	for _, c := range cols {
		switch c.Title {
		case "ID":
			row = append(row, shortFlowID(flow.ID))
		case "Method":
			row = append(row, truncate(sanitizeForTUI(sum.Method), c.Width))
		case "Host":
			row = append(row, truncate(sanitizeForTUI(flow.Host), c.Width))
		case "Path":
			row = append(row, truncate(sanitizeForTUI(compactPath(sum.URL)), c.Width))
		case "Status":
			row = append(row, statusStr)
		case "Size":
			size := formatByteSize(sum.RespLen)
			if flow.HasTag(model.TagResponseTruncated) {
				size += "+" // longer than what was captured
			}
			row = append(row, size)
		case "Scope":
			row = append(row, badge)
		case "Time":
			row = append(row, fmt.Sprintf("%dms", flow.Duration.Milliseconds()))
		}
	}
	return row
}

func shortFlowID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[len(id)-8:]
}

func (m *HistoryModel) Focus() {}
func (m *HistoryModel) Blur()  {}

func (m *HistoryModel) Resize(w, h int) {
	m.setSize(w, h)
}

// SelectedFlow returns the highlighted flow with headers and bodies, or nil
// when nothing is listed. If the store no longer has the flow, its metadata is
// returned.
func (m *HistoryModel) SelectedFlow() *model.Flow {
	if len(m.visible) == 0 {
		return nil
	}
	row := m.visible[clampCursor(m.table.Cursor(), len(m.visible))]
	m.selectedFlowID = row.ID
	if m.loaded != nil && m.loaded.ID == row.ID {
		return m.loaded
	}
	m.loaded = row
	if m.store != nil {
		full, err := m.store.GetFlow(context.Background(), row.ID)
		switch {
		case err != nil:
			m.loadErr = fmt.Errorf("load flow %s: %w", shortFlowID(row.ID), err)
		case full != nil:
			m.loaded = full
			m.loadErr = nil
		}
	}
	return m.loaded
}
