package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/report"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

var severityCycle = []model.Severity{"", model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical}

// maxFindings bounds the findings loaded into the Issues workspace.
const maxFindings = 100_000

// issuesView is workspace 5: findings from the passive scanner and
// extensions, with triage (confirm / false positive / reopen), notes and
// report export.
type issuesView struct {
	toolBase
	st       store.Store
	loaded   []*model.Finding // of the minimum severity
	findings []*model.Finding // those that pass the filter
	cursor   int
	minSev   int
	filter   filterInput
	err      error
	qErr     error
	dirty    bool

	prompt   textinput.Model
	noteFor  string // ID of the finding whose note is edited
	noteText string // the note before editing
	export   bool   // the prompt asks for a report file
}

func newIssuesView(st store.Store, id string) *issuesView {
	v := &issuesView{toolBase: toolBase{id: id}, st: st, filter: newFilterInput("text host:shop status:open|confirmed|fp")}
	v.reload()
	return v
}

func (v *issuesView) Title() string { return "Issues" }
func (v *issuesView) HelpText() string {
	switch {
	case v.prompting():
		return "enter: save  esc: cancel"
	case v.filter.editing:
		return "enter: apply  esc: clear"
	}
	return "j/k: move  enter: open flow  /: filter  s: severity  c: confirm  x: false positive  o: reopen  n: note  e: export  ^s: send-to"
}
func (v *issuesView) prompting() bool { return v.export || v.noteFor != "" }
func (v *issuesView) IsEditing() bool { return v.filter.editing || v.prompting() }

func (v *issuesView) reload() {
	if v.st == nil {
		return
	}
	v.loaded, v.err = v.st.ListFindings(bg(), store.FindingFilter{MinSeverity: severityCycle[v.minSev], Limit: maxFindings})
	v.dirty = false
	v.apply()
}

// apply filters the loaded findings and keeps the same one selected, so that
// a finding arriving above it cannot slide under a key press.
func (v *issuesView) apply() {
	selected := ""
	if f := v.selected(); f != nil {
		selected = f.ID
	}
	match, err := parseIssueFilter(v.filter.in.Value())
	if v.qErr = err; err != nil {
		return
	}
	v.findings = v.findings[:0:0]
	for _, f := range v.loaded {
		if match(f) {
			v.findings = append(v.findings, f)
		}
	}
	if i := slices.IndexFunc(v.findings, func(f *model.Finding) bool { return f.ID == selected }); i >= 0 {
		v.cursor = i
	}
	v.cursor = clampCursor(v.cursor, len(v.findings))
}

// parseIssueFilter reads words that must all match: host:x, status:x, or text
// found anywhere in the finding.
func parseIssueFilter(s string) (func(*model.Finding) bool, error) {
	var hosts, words []string
	var status model.FindingStatus
	for _, w := range strings.Fields(strings.ToLower(s)) {
		if h, ok := strings.CutPrefix(w, "host:"); ok {
			hosts = append(hosts, h)
		} else if st, ok := strings.CutPrefix(w, "status:"); ok {
			switch st {
			case "": // still typing
			case "open", "confirmed":
				status = model.FindingStatus(st)
			case "fp", "false", "false_positive", "false-positive":
				status = model.FindingFalsePositive
			default:
				return nil, fmt.Errorf("unknown status %q: use open, confirmed or fp", st)
			}
		} else {
			words = append(words, w)
		}
	}
	return func(f *model.Finding) bool {
		if status != "" && f.Status != status {
			return false
		}
		host := strings.ToLower(f.Host)
		if slices.ContainsFunc(hosts, func(h string) bool { return !strings.Contains(host, h) }) {
			return false
		}
		if len(words) == 0 {
			return true
		}
		text := strings.ToLower(strings.Join([]string{f.Title, f.CheckID, f.URL, f.Host, f.Evidence, f.Detail, f.Notes}, "\n"))
		return !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, w) })
	}, nil
}

func (v *issuesView) selected() *model.Finding {
	if v.cursor >= len(v.findings) {
		return nil
	}
	return v.findings[v.cursor]
}

func (v *issuesView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	switch e := m.(type) {
	case msg.FindingRaised:
		v.dirty = true
	case toolTickMsg:
		if v.dirty {
			v.reload()
		}
	case tea.PasteMsg:
		var cmd tea.Cmd
		if v.prompting() {
			v.prompt, cmd = v.prompt.Update(m)
		} else if v.filter.editing {
			v.filter.in, cmd = v.filter.in.Update(m)
			v.apply()
		}
		return v, cmd
	case tea.KeyPressMsg:
		if v.prompting() {
			return v, v.promptKey(e)
		}
		if ok, changed, cmd := v.filter.handle(e); ok {
			if changed {
				v.apply()
			}
			return v, cmd
		}
		return v, v.key(e.String())
	}
	return v, nil
}

func (v *issuesView) key(k string) tea.Cmd {
	if c, ok := moveCursor(k, v.cursor, len(v.findings), v.height/2); ok {
		v.cursor = c
		return nil
	}
	switch k {
	case "s":
		v.minSev = (v.minSev + 1) % len(severityCycle)
		v.reload()
		return nil
	case "e":
		return v.promptReport()
	}
	f := v.selected()
	if f == nil {
		return nil
	}
	switch k {
	case "c":
		return v.save(f.ID, model.FindingConfirmed, f.Notes)
	case "x":
		return v.save(f.ID, model.FindingFalsePositive, f.Notes)
	case "o":
		return v.save(f.ID, model.FindingOpen, f.Notes)
	case "n":
		v.noteFor, v.noteText = f.ID, f.Notes
		v.prompt = newPrompt("what you found out")
		v.prompt.SetValue(f.Notes)
		return textinput.Blink
	case "enter":
		flow := v.SelectedFlow()
		if flow == nil {
			return toast("The flow of this issue is no longer stored")
		}
		return func() tea.Msg { return openFlowMsg{flow} }
	}
	return nil
}

func (v *issuesView) save(id string, status model.FindingStatus, notes string) tea.Cmd {
	if err := v.st.UpdateFinding(bg(), id, status, notes); err != nil {
		return toast("update failed: %v", err)
	}
	v.reload()
	return nil
}

// promptReport asks for the file to export to.
func (v *issuesView) promptReport() tea.Cmd {
	v.noteFor, v.export = "", true
	v.prompt = newPrompt("report.html, .md, .sarif or .json")
	v.prompt.SetValue("ouroboros-report-" + time.Now().Format("20060102-150405") + ".html")
	return textinput.Blink
}

func (v *issuesView) promptKey(e tea.KeyPressMsg) tea.Cmd {
	switch e.String() {
	case "esc":
		v.noteFor, v.export = "", false
		return nil
	case "enter":
		text := strings.TrimSpace(v.prompt.Value())
		if v.export {
			return v.writeReport(text)
		}
		id := v.noteFor
		v.noteFor = ""
		i := slices.IndexFunc(v.loaded, func(f *model.Finding) bool { return f.ID == id })
		if i < 0 {
			return toast("This issue is no longer shown; the note was not saved")
		}
		if v.prompt.Value() == v.noteText {
			return nil
		}
		return v.save(id, v.loaded[i].Status, text)
	}
	var cmd tea.Cmd
	v.prompt, cmd = v.prompt.Update(e)
	return cmd
}

// writeReport exports the shown findings. On an error the prompt stays, to
// correct the name.
func (v *issuesView) writeReport(path string) tea.Cmd {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, rest)
		}
	}
	format, err := report.FormatOf(path)
	if err != nil {
		return toast("✗ %v", err)
	}
	r := report.New(v.findings, time.Now())
	if err := r.WriteFile(path, format, false); err != nil {
		return toast("✗ %v", err)
	}
	v.export = false
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return toast("✓ %d issues written to %s", len(r.Findings), path)
}

func (v *issuesView) SelectedFlow() *model.Flow {
	f := v.selected()
	if f == nil {
		return nil
	}
	for _, id := range f.FlowIDs { // the first may have been deleted
		if flow, err := v.st.GetFlow(bg(), id); err == nil && flow != nil {
			return flow
		}
	}
	return nil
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
	w := max(10, v.width)
	label := "all"
	if s := severityCycle[v.minSev]; s != "" {
		label = string(s) + "+"
	}
	head := stTitle.Render("Issues") + stMuted.Render(fmt.Sprintf("  %d of %d shown · severity %s · passive checks only", len(v.findings), len(v.loaded), label))
	rows := []string{truncate(head, w)}
	switch {
	case v.export:
		v.prompt.SetWidth(max(8, w-14))
		rows = append(rows, stInsert.Render("Export to: ")+v.prompt.View())
	case v.noteFor != "":
		v.prompt.SetWidth(max(8, w-9))
		rows = append(rows, stInsert.Render("Note: ")+v.prompt.View())
	case v.qErr != nil:
		rows = append(rows, truncate(v.filter.in.View(), w), truncate(stErr.Render(v.qErr.Error()), w))
	case v.filter.editing || v.filter.in.Value() != "":
		rows = append(rows, truncate(v.filter.in.View(), w))
	}
	if v.err != nil {
		return strings.Join(append(rows, stErr.Render(v.err.Error())), "\n")
	}
	if len(v.findings) == 0 {
		text := "No findings. The passive scanner checks every in-scope response."
		if len(v.loaded) > 0 {
			text = "No issue matches the filter."
		}
		return strings.Join(append(rows, truncate(stMuted.Render(text), w)), "\n")
	}
	room := max(4, v.height-len(rows)-1)
	listH := max(2, room/2)
	from, to := listWindow(len(v.findings), v.cursor, listH)
	lines := make([]string, 0, to-from)
	for _, f := range v.findings[from:to] {
		status := ""
		switch f.Status {
		case model.FindingConfirmed:
			status = stErr.Render(" ✓confirmed")
		case model.FindingFalsePositive:
			status = stMuted.Render(" ✗false-positive")
		}
		if f.Notes != "" {
			status += stMuted.Render(" ✎")
		}
		lines = append(lines, fmt.Sprintf("%s %s  %s%s", padRight(severityStyle(f.Severity), 8), oneLine(f.Title), stMuted.Render(oneLine(f.Host)), status))
	}
	rows = append(rows, renderRows(lines, v.cursor-from, listH, v.width), strings.Repeat("─", w), v.detail(room-listH))
	return strings.Join(rows, "\n")
}

func oneLine(s string) string { return strings.Join(strings.Fields(sanitizeForTUI(s)), " ") }

func (v *issuesView) detail(h int) string {
	f := v.findings[v.cursor]
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s  confidence: %s  check: %s\n", severityStyle(f.Severity), stHeader.Render(oneLine(f.Title)), f.Confidence, oneLine(f.CheckID))
	b.WriteString("URL: " + oneLine(f.URL) + "\n")
	if f.Notes != "" {
		b.WriteString(stInsert.Render("Note: ") + sanitizeForTUI(f.Notes) + "\n")
	}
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
		b.WriteString(stMuted.Render(fmt.Sprintf("\n%d flow(s); enter opens the first, ^s sends it to another tool", len(f.FlowIDs))))
	}
	lines := strings.Split(ansi.Wrap(b.String(), max(10, v.width), ""), "\n")
	return strings.Join(lines[:min(len(lines), max(1, h))], "\n")
}
