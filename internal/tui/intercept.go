package tui

import (
	"fmt"
	"slices"

	"charm.land/bubbles/v2/table"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// InterceptModel is a queue tab for paused/intercepted flows.
// Shows only flows with State == FlowIntercepted. Select + enter to edit/forward as floating.
type InterceptModel struct {
	id     string
	table  table.Model
	flows  []*model.Flow
	width  int
	height int
	// responses marks flows paused at the response (not the request).
	responses map[string]bool
}

func interceptColumns(width int) []table.Column {
	idW, methodW, hostW, pathW, timeW := 8, 7, 22, 0, 8
	const columns = 5
	avail := width - 2 - columns*cellPadding - (idW + methodW + hostW + timeW)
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
		table.Column{Title: "Time", Width: timeW},
	)
	return cols
}

// NewInterceptModel creates an empty queue.
func NewInterceptModel(width, height int) *InterceptModel {
	cols := interceptColumns(max(40, width))
	t := table.New(
		table.WithColumns(cols),
		table.WithFocused(true),
	)
	t.SetWidth(max(40, width) - 2)
	t.SetHeight(max(5, height-3))
	return &InterceptModel{
		id:     "intercept",
		table:  t,
		width:  width,
		height: height,
	}
}

func (m *InterceptModel) ID() string      { return m.id }
func (m *InterceptModel) Title() string   { return "Intercept" }
func (m *InterceptModel) Init() tea.Cmd   { return nil }
func (m *InterceptModel) IsEditing() bool { return false }
func (m *InterceptModel) HelpText() string {
	return "enter: edit  f: forward  d: drop  C: clear all  q: back"
}
func (m *InterceptModel) Focus() {}
func (m *InterceptModel) Blur()  {}

func (m *InterceptModel) Resize(w, h int) { m.setSize(w, h) }

func (m *InterceptModel) setSize(w, h int) {
	w = max(40, w)
	h = max(5, h)
	newCols := interceptColumns(w)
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
		m.table.SetRows(nil)
		m.table.SetColumns(newCols)
	}
	m.table.SetWidth(w - 2)
	m.table.SetHeight(h - 3)
	if changed {
		m.rebuildRows()
	}
	m.width = w
	m.height = h
}

func (m *InterceptModel) Update(msg tea.Msg) (workspace.View, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.setSize(v.Width, v.Height)
		return m, nil
	}
	var cmd tea.Cmd
	m.table, cmd = m.table.Update(msg)
	return m, cmd
}

func (m *InterceptModel) View() string {
	count := len(m.flows)
	header := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).
		Render(fmt.Sprintf(" Intercept Queue — %d paused", count))
	if count == 0 {
		header += lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("  (T toggles intercept; response intercept is in :options)")
	} else {
		header += lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("  enter: edit  ^e: $EDITOR  f:forward  d:drop  C:drop all")
	}
	return header + "\n" + m.table.View()
}

// Flows returns the paused flows, oldest first.
func (m *InterceptModel) Flows() []*model.Flow { return slices.Clone(m.flows) }

// Flow returns the paused flow with the given ID, or nil.
func (m *InterceptModel) Flow(id string) *model.Flow {
	for _, f := range m.flows {
		if f.ID == id {
			return f
		}
	}
	return nil
}

// AddFlow queues a flow whose request is paused.
func (m *InterceptModel) AddFlow(flow *model.Flow) {
	if flow == nil {
		return
	}
	if m.Flow(flow.ID) != nil {
		return
	}
	m.flows = append(m.flows, flow)
	m.rebuildRows()
}

// AddResponse queues a flow whose response is paused.
func (m *InterceptModel) AddResponse(flow *model.Flow) {
	if flow == nil {
		return
	}
	m.RemoveFlow(flow.ID)
	if m.responses == nil {
		m.responses = map[string]bool{}
	}
	m.responses[flow.ID] = true
	m.flows = append(m.flows, flow)
	m.rebuildRows()
}

// IsResponse reports whether the queued flow is paused at the response.
func (m *InterceptModel) IsResponse(id string) bool { return m.responses[id] }

// RemoveFlow takes a flow off the queue. An unknown ID is a no-op.
func (m *InterceptModel) RemoveFlow(id string) {
	delete(m.responses, id)
	n := len(m.flows)
	m.flows = slices.DeleteFunc(m.flows, func(f *model.Flow) bool { return f.ID == id })
	if len(m.flows) != n {
		m.rebuildRows()
	}
}

func (m *InterceptModel) ClearAll() {
	m.flows = nil
	m.responses = nil
	m.table.SetRows(nil)
	m.table.UpdateViewport()
}

func (m *InterceptModel) Len() int { return len(m.flows) }

func (m *InterceptModel) rebuildRows() {
	rows := make([]table.Row, 0, len(m.flows))
	for _, f := range m.flows {
		rows = append(rows, m.buildRow(f))
	}
	m.table.SetRows(rows)
	m.table.UpdateViewport()
}

func (m *InterceptModel) buildRow(flow *model.Flow) table.Row {
	method, path := "", ""
	if flow.Request != nil {
		method = flow.Request.Method
		path = compactPath(flow.Request.URL)
	}
	if m.responses[flow.ID] && flow.Response != nil {
		method = fmt.Sprintf("◀%d", flow.Response.StatusCode)
	}
	cols := m.table.Columns()
	row := make(table.Row, 0, len(cols))
	for _, c := range cols {
		switch c.Title {
		case "ID":
			row = append(row, shortFlowID(flow.ID))
		case "Method":
			row = append(row, truncate(sanitizeForTUI(method), c.Width))
		case "Host":
			row = append(row, truncate(sanitizeForTUI(flow.Host), c.Width))
		case "Path":
			row = append(row, truncate(sanitizeForTUI(path), c.Width))
		case "Time":
			row = append(row, fmt.Sprintf("%dms", flow.Duration.Milliseconds()))
		}
	}
	return row
}

// SelectedFlow returns the highlighted flow, or nil when the queue is empty.
func (m *InterceptModel) SelectedFlow() *model.Flow {
	if len(m.flows) == 0 {
		return nil
	}
	return m.flows[clampCursor(m.table.Cursor(), len(m.flows))]
}
