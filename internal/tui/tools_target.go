package tui

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/query"
	"github.com/TsaH0/ouroboros/internal/sitemap"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

type toolBase struct {
	id            string
	width, height int
}

func (b *toolBase) ID() string      { return b.id }
func (b *toolBase) Init() tea.Cmd   { return nil }
func (b *toolBase) Focus()          {}
func (b *toolBase) Blur()           {}
func (b *toolBase) Resize(w, h int) { b.width, b.height = w, h }

// filterInput is a one-line input used by list views ("/" to edit).
type filterInput struct {
	in      textinput.Model
	editing bool
}

func newFilterInput(placeholder string) filterInput {
	in := textinput.New()
	in.Prompt = "/ "
	in.Placeholder = placeholder
	return filterInput{in: in}
}

// handle returns (consumed, changed, cmd).
func (f *filterInput) handle(v tea.KeyPressMsg) (bool, bool, tea.Cmd) {
	if !f.editing {
		if v.String() == "/" {
			f.editing = true
			f.in.Focus()
			return true, false, textinput.Blink
		}
		return false, false, nil
	}
	switch v.String() {
	case "enter":
		f.editing = false
		f.in.Blur()
		return true, true, nil
	case "esc":
		f.editing = false
		f.in.Blur()
		f.in.SetValue("")
		return true, true, nil
	}
	var cmd tea.Cmd
	f.in, cmd = f.in.Update(v)
	return true, true, cmd
}

// ---------------------------------------------------------------- Target --

// targetView is workspace 1: the site map tree built from proxied, tool and
// recon-discovered URLs.
type targetView struct {
	toolBase
	eng      *engine.Engine
	expanded map[string]bool
	rows     []sitemap.Row
	cursor   int
	gen      uint64
	filter   filterInput
}

func newTargetView(eng *engine.Engine, id string) *targetView {
	v := &targetView{toolBase: toolBase{id: id}, eng: eng, expanded: map[string]bool{}, filter: newFilterInput("filter host/path")}
	v.reload()
	return v
}

func (v *targetView) Title() string { return "Target" }
func (v *targetView) HelpText() string {
	return "j/k: move  enter/l: expand  h: collapse  /: filter  ^s: send-to  I: inspect"
}
func (v *targetView) IsEditing() bool { return v.filter.editing }

func (v *targetView) reload() {
	if v.eng == nil {
		return
	}
	v.gen = v.eng.Sitemap.Generation()
	v.rows = v.eng.Sitemap.Flatten(v.expanded, v.filter.in.Value())
	v.cursor = clampCursor(v.cursor, len(v.rows))
}

func (v *targetView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	switch e := m.(type) {
	case toolTickMsg:
		if v.eng != nil && v.eng.Sitemap.Generation() != v.gen {
			v.reload()
		}
	case tea.PasteMsg:
		if v.filter.editing {
			var cmd tea.Cmd
			v.filter.in, cmd = v.filter.in.Update(m)
			v.reload()
			return v, cmd
		}
	case tea.KeyPressMsg:
		if ok, changed, cmd := v.filter.handle(e); ok {
			if changed {
				v.reload()
			}
			return v, cmd
		}
		k := e.String()
		if c, ok := moveCursor(k, v.cursor, len(v.rows), v.height-4); ok {
			v.cursor = c
			return v, nil
		}
		if len(v.rows) == 0 {
			return v, nil
		}
		row := v.rows[v.cursor]
		switch k {
		case "enter", "l", "right", "space":
			if row.HasChildren {
				v.expanded[row.Key] = !v.expanded[row.Key]
				v.reload()
			}
		case "h", "left":
			if v.expanded[row.Key] {
				delete(v.expanded, row.Key)
			} else {
				for i := v.cursor - 1; i >= 0; i-- {
					if v.rows[i].Depth < row.Depth {
						v.cursor = i
						delete(v.expanded, v.rows[i].Key)
						break
					}
				}
			}
			v.reload()
		}
	}
	return v, nil
}

// SelectedFlow loads the most recent flow for the selected node.
func (v *targetView) SelectedFlow() *model.Flow {
	if v.eng == nil || len(v.rows) == 0 || v.rows[v.cursor].LastFlowID == "" {
		return nil
	}
	f, err := v.eng.Store.GetFlow(bg(), v.rows[v.cursor].LastFlowID)
	if err != nil {
		return nil
	}
	return f
}

func (v *targetView) View() string {
	if v.eng == nil {
		return stMuted.Render("Target needs the engine (start ouroboros normally).")
	}
	head := stTitle.Render("Site map") + stMuted.Render(fmt.Sprintf("  %d nodes", len(v.rows)))
	if v.filter.editing || v.filter.in.Value() != "" {
		head += "  " + v.filter.in.View()
	}
	lines := make([]string, len(v.rows))
	for i, r := range v.rows {
		icon := "  "
		if r.HasChildren {
			icon = "▸ "
			if r.Expanded {
				icon = "▾ "
			}
		}
		label := sanitizeForTUI(r.Label)
		switch {
		case !r.Requested:
			label = stMuted.Render(label + " (discovered)")
		case r.Scope == model.ScopeOutOfScope:
			label = stMuted.Render(label)
		}
		extra := ""
		if r.Issues > 0 {
			extra += stErr.Render(fmt.Sprintf(" ⚑%d", r.Issues))
		}
		if r.Flows > 0 {
			extra += stMuted.Render(fmt.Sprintf(" ·%d", r.Flows))
		}
		lines[i] = strings.Repeat("  ", r.Depth) + icon + label + extra
	}
	listH := max(3, v.height-2)
	if len(lines) == 0 {
		return head + "\n" + stMuted.Render("No traffic yet. Browse through the proxy, run recon, or send from Repeater.")
	}
	if v.width < 90 {
		return head + "\n" + renderRows(lines, v.cursor, listH, v.width)
	}
	leftW := v.width * 55 / 100
	return head + "\n" + sideBySide(renderRows(lines, v.cursor, listH, leftW), v.nodeInfo(), leftW, v.width, listH)
}

func (v *targetView) nodeInfo() string {
	if len(v.rows) == 0 {
		return ""
	}
	r := v.rows[v.cursor]
	var b strings.Builder
	b.WriteString(stHeader.Render(sanitizeForTUI(r.Key)) + "\n\n")
	if !r.Requested {
		b.WriteString(stWarn.Render("Discovered by recon, not yet requested.") + "\n")
	}
	fmt.Fprintf(&b, "Requests:  %d\n", r.Flows)
	if len(r.Methods) > 0 {
		b.WriteString("Methods:   " + strings.Join(r.Methods, " ") + "\n")
	}
	if len(r.Statuses) > 0 {
		parts := make([]string, len(r.Statuses))
		for i, s := range r.Statuses {
			parts[i] = renderStatusBadge(s)
		}
		b.WriteString("Statuses:  " + strings.Join(parts, " ") + "\n")
	}
	if len(r.Params) > 0 {
		b.WriteString("Params:    " + sanitizeForTUI(strings.Join(r.Params, ", ")) + "\n")
	}
	if r.Issues > 0 {
		b.WriteString(stErr.Render(fmt.Sprintf("Issues:    %d (see 5 Issues)", r.Issues)) + "\n")
	}
	scope := "unknown"
	switch r.Scope {
	case model.ScopeInScope:
		scope = "in scope"
	case model.ScopeOutOfScope:
		scope = "out of scope"
	}
	b.WriteString("Scope:     " + scope + "\n")
	return b.String()
}

// ---------------------------------------------------------------- Logger --

// loggerView is workspace 8: every request from every tool (proxy,
// Repeater, extensions), newest first, filterable with the query language.
type loggerView struct {
	toolBase
	eng     *engine.Engine
	entries []model.FlowSummary
	total   uint64
	gen     uint64
	cursor  int
	filter  filterInput
	qErr    error
}

func newLoggerView(eng *engine.Engine, id string) *loggerView {
	v := &loggerView{toolBase: toolBase{id: id}, eng: eng, filter: newFilterInput(`source:repeater status:>=400 body~"error"`)}
	v.reload()
	return v
}

func (v *loggerView) Title() string { return "Logger" }
func (v *loggerView) HelpText() string {
	return "j/k: move  /: query (host: status: source: body~)  ^s: send-to  I: inspect"
}
func (v *loggerView) IsEditing() bool { return v.filter.editing }

func (v *loggerView) reload() {
	if v.eng == nil {
		return
	}
	var q *query.Query
	v.qErr = nil
	if s := strings.TrimSpace(v.filter.in.Value()); s != "" {
		q, v.qErr = query.Parse(s)
	}
	if v.qErr != nil {
		return
	}
	selected := ""
	if v.cursor > 0 && v.cursor < len(v.entries) {
		selected = v.entries[v.cursor].ID
	}
	v.gen, v.total = v.eng.Logger.Generation(), v.eng.Logger.Total()
	v.entries = v.eng.Logger.Entries(q)
	slices.Reverse(v.entries)
	// The log holds no bodies, so full-text terms are looked up in the store
	// once the query is complete.
	if q.HasText() && !v.filter.editing && len(v.entries) > 0 {
		matches, err := v.textMatches(q, v.entries[len(v.entries)-1].ID)
		if err != nil {
			v.qErr = err
			return
		}
		v.entries = slices.DeleteFunc(v.entries, func(s model.FlowSummary) bool { return !matches[s.ID] })
	}
	// New entries appear on top; stay on the selected one. A cursor on the
	// first line follows the newest.
	if i := slices.IndexFunc(v.entries, func(s model.FlowSummary) bool { return s.ID == selected }); selected != "" && i >= 0 {
		v.cursor = i
	}
	v.cursor = clampCursor(v.cursor, len(v.entries))
}

// textMatches returns the stored flows matching q, back to the oldest ID.
func (v *loggerView) textMatches(q *query.Query, oldest string) (map[string]bool, error) {
	ids := map[string]bool{}
	fq := store.FlowQuery{Filter: q, Limit: maxHistoryFlows}
	for {
		page, err := v.eng.Store.QueryFlows(bg(), fq)
		if err != nil {
			return nil, err
		}
		for _, f := range page.Flows {
			ids[f.ID] = true
		}
		if page.Next == "" || page.Next < oldest {
			return ids, nil
		}
		fq.Cursor = page.Next
	}
}

func (v *loggerView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	switch e := m.(type) {
	case toolTickMsg:
		if v.eng != nil && v.eng.Logger.Generation() != v.gen {
			v.reload()
		}
	case tea.PasteMsg:
		if v.filter.editing {
			var cmd tea.Cmd
			v.filter.in, cmd = v.filter.in.Update(m)
			v.reload()
			return v, cmd
		}
	case tea.KeyPressMsg:
		if ok, changed, cmd := v.filter.handle(e); ok {
			if changed {
				v.reload()
			}
			return v, cmd
		}
		if c, ok := moveCursor(e.String(), v.cursor, len(v.entries), v.height-4); ok {
			v.cursor = c
		}
	}
	return v, nil
}

func (v *loggerView) SelectedFlow() *model.Flow {
	if v.eng == nil || len(v.entries) == 0 {
		return nil
	}
	f, err := v.eng.Store.GetFlow(bg(), v.entries[v.cursor].ID)
	if err != nil {
		return nil
	}
	return f
}

func (v *loggerView) View() string {
	if v.eng == nil {
		return stMuted.Render("Logger needs the engine.")
	}
	head := stTitle.Render("Logger") + stMuted.Render(fmt.Sprintf("  %d shown · %d logged", len(v.entries), v.total))
	if v.filter.editing || v.filter.in.Value() != "" {
		head += "  " + v.filter.in.View()
	}
	if v.qErr != nil {
		head += "\n" + stErr.Render("query: "+sanitizeForTUI(v.qErr.Error()))
	}
	lines := make([]string, len(v.entries))
	for i, s := range v.entries {
		status := "—"
		if s.Status > 0 {
			status = strconv.Itoa(s.Status)
		}
		lines[i] = fmt.Sprintf("%s  %-9s %-7s %-4s %-28s %s  %s",
			s.StartTime.Local().Format("15:04:05"), string(s.Source), sanitizeForTUI(s.Method), status,
			truncate(sanitizeForTUI(s.Host), 28), sanitizeForTUI(s.Path), stMuted.Render(formatByteSize(s.RespLen)))
	}
	return head + "\n" + renderRows(lines, v.cursor, max(3, v.height-3), v.width)
}

// sortedKeys returns map keys sorted.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
