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
	"github.com/TsaH0/ouroboros/internal/msg"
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

// ---------------------------------------------------------------- Issues --

var severityCycle = []model.Severity{"", model.SeverityLow, model.SeverityMedium, model.SeverityHigh}

// issuesView is workspace 5: findings from the passive scanner and
// extensions, with triage (confirm / false positive / reopen).
type issuesView struct {
	toolBase
	st       store.Store
	findings []*model.Finding
	cursor   int
	minSev   int
	err      error
	dirty    bool
}

func newIssuesView(st store.Store, id string) *issuesView {
	v := &issuesView{toolBase: toolBase{id: id}, st: st}
	v.reload()
	return v
}

func (v *issuesView) Title() string { return "Issues" }
func (v *issuesView) HelpText() string {
	return "j/k: move  s: min severity  c: confirm  x: false positive  o: reopen  ^s: send-to"
}
func (v *issuesView) IsEditing() bool { return false }

func (v *issuesView) reload() {
	if v.st == nil {
		return
	}
	fs, err := v.st.ListFindings(bg(), store.FindingFilter{MinSeverity: severityCycle[v.minSev], Limit: 5000})
	v.findings, v.err, v.dirty = fs, err, false
	v.cursor = clampCursor(v.cursor, len(v.findings))
}

func (v *issuesView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	switch e := m.(type) {
	case msg.FindingRaised:
		v.dirty = true
	case toolTickMsg:
		if v.dirty {
			v.reload()
		}
	case tea.KeyPressMsg:
		k := e.String()
		if c, ok := moveCursor(k, v.cursor, len(v.findings), v.height/2); ok {
			v.cursor = c
			return v, nil
		}
		switch k {
		case "s":
			v.minSev = (v.minSev + 1) % len(severityCycle)
			v.reload()
		case "c", "x", "o":
			if len(v.findings) == 0 {
				return v, nil
			}
			status := map[string]model.FindingStatus{"c": model.FindingConfirmed, "x": model.FindingFalsePositive, "o": model.FindingOpen}[k]
			f := v.findings[v.cursor]
			if err := v.st.UpdateFinding(bg(), f.ID, status, f.Notes); err != nil {
				return v, toast("update failed: %v", err)
			}
			v.reload()
		}
	}
	return v, nil
}

func (v *issuesView) SelectedFlow() *model.Flow {
	if len(v.findings) == 0 || len(v.findings[v.cursor].FlowIDs) == 0 {
		return nil
	}
	f, err := v.st.GetFlow(bg(), v.findings[v.cursor].FlowIDs[0])
	if err != nil {
		return nil
	}
	return f
}

func severityStyle(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return stErr.Bold(true).Render(strings.ToUpper(string(s)))
	case model.SeverityMedium:
		return stWarn.Render(strings.ToUpper(string(s)))
	case model.SeverityLow:
		return stOK.Render(strings.ToUpper(string(s)))
	}
	return stMuted.Render(strings.ToUpper(string(s)))
}

func (v *issuesView) View() string {
	label := "all"
	if s := severityCycle[v.minSev]; s != "" {
		label = string(s) + "+"
	}
	head := stTitle.Render("Issues") + stMuted.Render(fmt.Sprintf("  %d shown · severity %s · passive checks only", len(v.findings), label))
	if v.err != nil {
		return head + "\n" + stErr.Render(v.err.Error())
	}
	if len(v.findings) == 0 {
		return head + "\n" + stMuted.Render("No findings. The passive scanner checks every in-scope response.")
	}
	lines := make([]string, len(v.findings))
	for i, f := range v.findings {
		status := ""
		switch f.Status {
		case model.FindingConfirmed:
			status = stErr.Render(" ✓confirmed")
		case model.FindingFalsePositive:
			status = stMuted.Render(" ✗false-positive")
		}
		lines[i] = fmt.Sprintf("%s %s  %s%s", padRight(severityStyle(f.Severity), 8), sanitizeForTUI(f.Title), stMuted.Render(sanitizeForTUI(f.Host)), status)
	}
	listH := max(3, (v.height-2)/2)
	return head + "\n" + renderRows(lines, v.cursor, listH, v.width) + "\n" + strings.Repeat("─", max(1, v.width)) + "\n" + v.detail(v.height-listH-3)
}

func (v *issuesView) detail(h int) string {
	f := v.findings[v.cursor]
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s  confidence: %s  check: %s\n", severityStyle(f.Severity), stHeader.Render(sanitizeForTUI(f.Title)), f.Confidence, f.CheckID)
	b.WriteString("URL: " + sanitizeForTUI(f.URL) + "\n")
	if f.Evidence != "" {
		b.WriteString("Evidence: " + sanitizeForTUI(f.Evidence) + "\n")
	}
	if f.Detail != "" {
		b.WriteString("\n" + sanitizeForTUI(f.Detail) + "\n")
	}
	if f.Remediation != "" {
		b.WriteString("\n" + stOK.Render("Fix: ") + sanitizeForTUI(f.Remediation) + "\n")
	}
	if len(f.FlowIDs) > 0 {
		b.WriteString(stMuted.Render(fmt.Sprintf("\n%d flow(s); ^s sends the first to another tool", len(f.FlowIDs))))
	}
	lines := strings.Split(b.String(), "\n")
	if len(lines) > h && h > 0 {
		lines = lines[:h]
	}
	return strings.Join(lines, "\n")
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
