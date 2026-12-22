package tui

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/fuzzer"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// Fields of the fuzzer form, after those of requestEditor.
const (
	fieldPayloads = fieldCount + iota
	fieldRate
	fieldWorkers
	fieldLimit
	fieldGrep
	fuzzFieldCount
)

const defaultFuzzLimit = 1000

// fuzzTickMsg refreshes the results of a running attack.
type fuzzTickMsg struct{}

func fuzzTick() tea.Cmd {
	return tea.Tick(250*time.Millisecond, func(time.Time) tea.Msg { return fuzzTickMsg{} })
}

// openFlowMsg shows an exchange in the flow viewer.
type openFlowMsg struct{ flow *model.Flow }

// fuzzCompareMsg puts two responses into the Comparer.
type fuzzCompareMsg struct{ baseline, flow *model.Flow }

var fuzzSorts = []string{"sent", "difference", "status", "length", "time"}

// fuzzerView sets up an attack and shows its results.
type fuzzerView struct {
	toolBase
	requestEditor // focusIdx also covers the fields below
	eng           *engine.Engine

	payloadsIn textarea.Model
	rateIn     textinput.Model
	workersIn  textinput.Model
	limitIn    textinput.Model
	grepIn     textinput.Model
	raw        bool
	http2      bool
	redirects  bool
	marks      int // how often m was pressed
	editing    bool
	err        error
	confirm    *fuzzer.Config // waiting for y or n
	confirmMsg string

	attack   *fuzzer.Attack
	status   fuzzer.Status
	results  []fuzzer.Result
	rows     []int // indexes into results, sorted and filtered
	cursor   int
	sort     int
	onlyDiff bool
	showRes  bool
	saved    map[int]bool // by Result.Index
}

func newFuzzerView(eng *engine.Engine, id string) *fuzzerView {
	number := func(n int) textinput.Model {
		in := textinput.New()
		in.Prompt = ""
		in.SetWidth(8)
		in.SetValue(strconv.Itoa(n))
		return in
	}
	v := &fuzzerView{toolBase: toolBase{id: id}, eng: eng, requestEditor: newRequestEditor(nil, false),
		payloadsIn: newTextarea("one payload per line\n@range 1-500\n@file ~/words.txt"),
		rateIn:     number(fuzzer.DefaultRate), workersIn: number(fuzzer.DefaultWorkers), limitIn: number(defaultFuzzLimit),
		grepIn: textinput.New()}
	v.grepIn.Prompt = ""
	v.grepIn.Placeholder = "regex, e.g. error|id=(\\d+)"
	return v
}

func (v *fuzzerView) Title() string { return "Fuzzer" }

func (v *fuzzerView) HelpText() string {
	switch {
	case v.confirm != nil:
		return "y: start  n: cancel"
	case v.editing:
		return "esc: done  tab: next field  ctrl+t: insert §  F5: start"
	case v.showRes:
		return "space: pause  x: stop  o: sort  d: only different  enter: open  c: compare  S: save  ^s: send to  b: setup"
	}
	return "j/k: field  i: edit  m: mark next value  M: unmark  e: encoding  R: redirects  H: HTTP/2  enter: start  b: results"
}

func (v *fuzzerView) IsEditing() bool       { return v.editing || v.confirm != nil }
func (v *fuzzerView) OwnsKey(k string) bool { return k == "i" }

// running reports whether the attack may still send requests.
func (v *fuzzerView) running() bool { return v != nil && v.attack != nil && v.status.State.Active() }

// badge is the reminder in the top bar that requests are being sent.
func (v *fuzzerView) badge() string {
	if !v.running() {
		return ""
	}
	label := "FUZZ"
	if v.status.State == fuzzer.Paused {
		label = "FUZZ PAUSED"
	}
	return fmt.Sprintf("%s %d/%d", label, v.status.Results, v.status.Total)
}

// load fills the form with the request of f and marks its first value.
func (v *fuzzerView) load(f *model.Flow) error {
	if v.running() {
		return engine.ErrAttackRunning
	}
	if f == nil || f.Request == nil {
		return errors.New("nothing to fuzz")
	}
	if f.HasTag(model.TagRequestTruncated) {
		return errors.New("only the start of this request's body was captured, so it cannot be repeated")
	}
	req, _ := f.Request.Decoded()
	v.requestEditor.load(withReadableEncodings(req), false)
	v.marks, v.err, v.showRes, v.focusIdx = 0, nil, false, fieldPayloads
	v.markNext()
	return nil
}

func (v *fuzzerView) setRequest(e repeater.Edits) {
	v.requestEditor.load(messageFromEdits(e), false)
}

func (v *fuzzerView) markNext() {
	options := fuzzer.Suggest(v.edits())
	if len(options) == 0 {
		v.err = errors.New("found no value to mark; put § on both sides of one (i to edit, ctrl+t types §)")
		return
	}
	v.setRequest(options[v.marks%len(options)])
	v.marks++
	v.err = nil
}

// prepare validates the form and asks for confirmation.
func (v *fuzzerView) prepare() {
	v.editing = false
	v.blurAll()
	cfg, more, err := v.config()
	if err != nil {
		v.err = err
		return
	}
	v.err, v.confirm = nil, cfg
	u, _ := url.Parse(cfg.Template.Baseline().URL) // checked by config
	took := time.Duration(len(cfg.Payloads)) * time.Second / time.Duration(cfg.Rate)
	v.confirmMsg = fmt.Sprintf("Send %d requests to %s, at most %d per second (%s or more)?",
		len(cfg.Payloads), u.Host, cfg.Rate, max(took, time.Second).Round(time.Second))
	if more {
		v.confirmMsg += fmt.Sprintf(" Only the first %d payloads: raise the limit for more.", len(cfg.Payloads))
	}
}

func (v *fuzzerView) config() (*fuzzer.Config, bool, error) {
	if v.eng == nil {
		return nil, false, errors.New("the fuzzer needs the engine")
	}
	if v.running() {
		return nil, false, engine.ErrAttackRunning
	}
	e := v.edits()
	e.FollowRedirects = v.redirects
	tpl, err := fuzzer.ParseTemplate(e)
	if err != nil {
		return nil, false, err
	}
	if err := v.eng.CheckFuzzTarget(tpl.Baseline().URL); err != nil {
		if errors.Is(err, engine.ErrHostNotNamed) {
			err = fmt.Errorf("%w. Add the host in Scope (9), or press i on it in History", err)
		}
		return nil, false, err
	}
	cfg := &fuzzer.Config{Template: tpl, Raw: v.raw}
	limit := 0
	for _, f := range []struct {
		name string
		in   textinput.Model
		max  int
		to   *int
	}{{"rate", v.rateIn, fuzzer.MaxRate, &cfg.Rate}, {"workers", v.workersIn, fuzzer.MaxWorkers, &cfg.Workers}, {"limit", v.limitIn, fuzzer.MaxPayloads, &limit}} {
		n, err := strconv.Atoi(strings.TrimSpace(f.in.Value()))
		if err != nil || n < 1 || n > f.max {
			return nil, false, fmt.Errorf("%s must be a number from 1 to %d", f.name, f.max)
		}
		*f.to = n
	}
	if pattern := v.grepIn.Value(); pattern != "" {
		if cfg.Grep, err = regexp.Compile(pattern); err != nil {
			return nil, false, fmt.Errorf("grep: %w", err)
		}
	}
	var more bool
	cfg.Payloads, more, err = fuzzer.ParsePayloads(v.payloadsIn.Value(), limit)
	return cfg, more, err
}

func (v *fuzzerView) start(cfg fuzzer.Config) tea.Cmd {
	a, err := v.eng.StartFuzz(cfg, v.http2)
	if err != nil {
		v.err = err
		return nil
	}
	v.attack, v.status, v.results, v.rows = a, a.Status(), nil, nil
	v.cursor, v.saved, v.showRes = 0, map[int]bool{}, true
	return fuzzTick()
}

// tick fetches new results. It returns nil when there will be no more.
func (v *fuzzerView) tick() tea.Cmd {
	if v == nil || v.attack == nil {
		return nil
	}
	v.status = v.attack.Status() // before the results, so none are missed at the end
	if fresh := v.attack.Results(len(v.results)); len(fresh) > 0 {
		v.results = append(v.results, fresh...)
		v.arrange()
	}
	if v.running() {
		return fuzzTick()
	}
	return toast("Fuzzer %s: %d results, %d different", v.status.State, v.status.Results, v.status.Diffs)
}

// arrange sorts and filters the rows and keeps the same result selected.
func (v *fuzzerView) arrange() {
	selected := -1
	if v.cursor < len(v.rows) {
		selected = v.rows[v.cursor]
	}
	v.rows = v.rows[:0]
	for i, r := range v.results {
		if !v.onlyDiff || r.Interesting() || r.Err != "" {
			v.rows = append(v.rows, i)
		}
	}
	rank := func(r fuzzer.Result) int {
		switch {
		case r.Interesting():
			return 0
		case r.Err != "":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(v.rows, func(i, j int) int {
		a, b := v.results[i], v.results[j]
		by := 0
		switch fuzzSorts[v.sort] {
		case "difference":
			by = cmp.Compare(rank(a), rank(b))
		case "status":
			by = cmp.Compare(a.Status, b.Status)
		case "length":
			by = cmp.Compare(b.Length, a.Length)
		case "time":
			by = cmp.Compare(b.Time, a.Time)
		}
		return cmp.Or(by, cmp.Compare(a.Index, b.Index))
	})
	if i := slices.Index(v.rows, selected); i >= 0 {
		v.cursor = i
	}
	v.cursor = clampCursor(v.cursor, len(v.rows))
}

func (v *fuzzerView) selected() (fuzzer.Result, bool) {
	if len(v.rows) == 0 {
		return fuzzer.Result{}, false
	}
	return v.results[v.rows[v.cursor]], true
}

// SelectedFlow is the exchange of the selected result, or the request being
// set up, without markers.
func (v *fuzzerView) SelectedFlow() *model.Flow {
	if !v.showRes {
		return &model.Flow{Request: messageFromEdits(fuzzer.Strip(v.edits()))}
	}
	r, ok := v.selected()
	if !ok {
		return nil
	}
	f, _ := v.attack.Flow(r)
	return f
}

func (v *fuzzerView) blurAll() {
	v.blur()
	v.payloadsIn.Blur()
	for _, in := range []*textinput.Model{&v.rateIn, &v.workersIn, &v.limitIn, &v.grepIn} {
		in.Blur()
	}
}

func (v *fuzzerView) focusInput() {
	v.blurAll()
	switch v.focusIdx {
	case fieldPayloads:
		v.payloadsIn.Focus()
	case fieldRate:
		v.rateIn.Focus()
	case fieldWorkers:
		v.workersIn.Focus()
	case fieldLimit:
		v.limitIn.Focus()
	case fieldGrep:
		v.grepIn.Focus()
	default:
		v.focusField()
	}
}

func (v *fuzzerView) updateInput(m tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	switch v.focusIdx {
	case fieldPayloads:
		v.payloadsIn, cmd = v.payloadsIn.Update(m)
	case fieldRate:
		v.rateIn, cmd = v.rateIn.Update(m)
	case fieldWorkers:
		v.workersIn, cmd = v.workersIn.Update(m)
	case fieldLimit:
		v.limitIn, cmd = v.limitIn.Update(m)
	case fieldGrep:
		v.grepIn, cmd = v.grepIn.Update(m)
	default:
		cmd = v.updateField(m)
	}
	return cmd
}

func (v *fuzzerView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	switch e := m.(type) {
	case tea.PasteMsg:
		if v.editing {
			return v, v.updateInput(e)
		}
	case tea.KeyPressMsg:
		switch {
		case v.confirm != nil:
			return v, v.confirmKey(e.String())
		case v.editing:
			return v, v.editKey(e)
		case v.showRes:
			return v, v.resultKey(e.String())
		}
		return v, v.setupKey(e.String())
	}
	return v, nil
}

func (v *fuzzerView) confirmKey(k string) tea.Cmd {
	switch k {
	case "y", "Y":
		cfg := *v.confirm
		v.confirm = nil
		return v.start(cfg)
	case "n", "N", "esc", "q":
		v.confirm = nil
	}
	return nil
}

func (v *fuzzerView) editKey(e tea.KeyPressMsg) tea.Cmd {
	switch e.String() {
	case "esc":
		v.editing = false
		v.blurAll()
	case "tab":
		v.focusIdx = (v.focusIdx + 1) % fuzzFieldCount
		v.focusInput()
	case "shift+tab":
		v.focusIdx = (v.focusIdx + fuzzFieldCount - 1) % fuzzFieldCount
		v.focusInput()
	case "f5":
		v.prepare()
	case "ctrl+t":
		if v.focusIdx < fieldCount {
			return v.updateInput(tea.KeyPressMsg{Code: '§', Text: fuzzer.Marker})
		}
	default:
		return v.updateInput(e)
	}
	return nil
}

func (v *fuzzerView) setupKey(k string) tea.Cmd {
	switch k {
	case "j", "down", "tab":
		v.focusIdx = (v.focusIdx + 1) % fuzzFieldCount
	case "k", "up", "shift+tab":
		v.focusIdx = (v.focusIdx + fuzzFieldCount - 1) % fuzzFieldCount
	case "i":
		v.editing = true
		v.focusInput()
	case "m":
		v.markNext()
	case "M":
		v.setRequest(fuzzer.Strip(v.edits()))
	case "e":
		v.raw = !v.raw
	case "R":
		v.redirects = !v.redirects
	case "H":
		v.http2 = !v.http2
	case "enter", "s", "f5":
		v.prepare()
	case "b":
		v.showRes = v.attack != nil
	}
	return nil
}

func (v *fuzzerView) resultKey(k string) tea.Cmd {
	if c, ok := moveCursor(k, v.cursor, len(v.rows), max(1, v.height-8)); ok {
		v.cursor = c
		return nil
	}
	switch k {
	case "space", " ":
		if v.status.State == fuzzer.Paused {
			v.attack.Resume()
		} else {
			v.attack.Pause()
		}
		v.status = v.attack.Status()
	case "x":
		if v.running() {
			v.attack.Stop() // quick: requests in flight are cancelled
			v.status = v.attack.Status()
		}
	case "o":
		v.sort = (v.sort + 1) % len(fuzzSorts)
		v.arrange()
		v.cursor = 0 // the point of sorting is what comes first
	case "d":
		v.onlyDiff = !v.onlyDiff
		v.arrange()
		v.cursor = 0
	case "b", "esc":
		v.showRes = false
	case "enter", "c", "S":
		return v.rowKey(k)
	}
	return nil
}

func (v *fuzzerView) rowKey(k string) tea.Cmd {
	r, ok := v.selected()
	if !ok {
		return nil
	}
	f, complete := v.attack.Flow(r)
	if !complete {
		if r.Err != "" {
			return toast("There is no response: %s", r.Err)
		}
		return toast("This response was not kept to save memory; ^s r sends the request again")
	}
	switch k {
	case "enter":
		return func() tea.Msg { return openFlowMsg{f} }
	case "c":
		_, base := v.attack.Baseline()
		return func() tea.Msg { return fuzzCompareMsg{baseline: base, flow: f} }
	}
	if v.saved[r.Index] {
		return toast("Already saved")
	}
	v.saved[r.Index] = true
	c := f.Snapshot()
	c.Notes = strings.TrimSpace(c.Notes + "\nfuzzer payload: " + truncate(r.Payload, 200))
	eng := v.eng
	return func() tea.Msg {
		eng.RecordFlow(c)
		return toastMsg("✓ Saved; see Logger (8), filter source:fuzzer")
	}
}

// ------------------------------------------------------------------ View --

func (v *fuzzerView) View() string {
	if v.showRes {
		return v.viewResults()
	}
	return v.viewSetup()
}

func (v *fuzzerView) label(idx int, name string) string {
	if v.focusIdx == idx {
		return stInsert.Render("▶ " + name)
	}
	return "  " + name
}

func (v *fuzzerView) viewSetup() string {
	onOff := func(b bool, on, off string) string {
		if b {
			return on
		}
		return off
	}
	mode := ""
	if v.editing {
		mode = "  " + stInsert.Render("INSERT")
	}
	head := stTitle.Render("Fuzzer") + mode + stMuted.Render("  payloads replace the text between two §  ·  "+
		onOff(v.raw, "payloads raw", "payloads encoded in URLs and forms")+" · redirects "+onOff(v.redirects, "on", "off")+" · "+onOff(v.http2, "h2", "h1"))
	note := stMuted.Render("Requests only go to hosts that a scope rule names.")
	switch {
	case v.confirm != nil:
		note = stWarn.Bold(true).Render(v.confirmMsg + "  y/n")
	case v.err != nil:
		note = stErr.Render("✗ " + sanitizeForTUI(v.err.Error()))
	}
	w := max(20, v.width)
	head = truncate(head, w)
	note = lipgloss.NewStyle().Width(w).Render(note)
	room := max(6, v.height-1-lipgloss.Height(note))
	side := w >= 96
	leftW, rightW := w, w
	if side {
		leftW = w * 3 / 5
		rightW = w - leftW - 2
	}
	areas := max(3, room-9) // rows for headers, body and, when stacked, payloads
	headersH, bodyH, payloadsH := max(1, (room-4)/2), max(1, room-4-(room-4)/2), max(1, room-5)
	if !side {
		headersH, bodyH = max(1, areas/3), max(1, areas/3)
		payloadsH = max(1, areas-headersH-bodyH)
	}
	v.methodIn.SetWidth(max(8, leftW-14))
	v.urlIn.SetWidth(max(12, leftW-14))
	v.headersIn.SetWidth(leftW - 2)
	v.headersIn.SetHeight(headersH)
	v.bodyIn.SetWidth(leftW - 2)
	v.bodyIn.SetHeight(bodyH)
	v.payloadsIn.SetWidth(rightW - 2)
	v.payloadsIn.SetHeight(payloadsH)
	v.grepIn.SetWidth(max(8, rightW-12))

	request := strings.Join([]string{
		v.fieldLabel(fieldMethod) + v.methodIn.View(),
		v.fieldLabel(fieldURL) + v.urlIn.View(),
		v.fieldLabel(fieldHeaders), v.headersIn.View(),
		v.fieldLabel(fieldBody), v.bodyIn.View(),
	}, "\n")
	options := strings.Join([]string{
		v.label(fieldPayloads, "Payloads: ") + stMuted.Render("one per line, @range 1-500, @file path, @empty"), v.payloadsIn.View(),
		v.label(fieldRate, "Rate/s: ") + v.rateIn.View() + v.label(fieldWorkers, "Workers: ") + v.workersIn.View(),
		v.label(fieldLimit, "Limit: ") + v.limitIn.View(),
		v.label(fieldGrep, "Grep: ") + v.grepIn.View(),
	}, "\n")
	if side {
		return head + "\n" + note + "\n" + sideBySide(request, options, leftW, w, room)
	}
	return head + "\n" + note + "\n" + request + "\n" + options
}

func diffLabels(r fuzzer.Result) string {
	var out []string
	for _, d := range []struct {
		bit  fuzzer.Difference
		name string
	}{{fuzzer.DiffStatus, "status"}, {fuzzer.DiffLength, "length"}, {fuzzer.DiffGrep, "grep"}, {fuzzer.DiffSlow, "slow"}} {
		if r.Diff&d.bit != 0 {
			out = append(out, d.name)
		}
	}
	return strings.Join(out, ",")
}

func (v *fuzzerView) viewResults() string {
	st := v.status
	state := stOK
	switch st.State {
	case fuzzer.Paused, fuzzer.Stopped:
		state = stWarn
	case fuzzer.Failed:
		state = stErr
	}
	filter := ""
	if v.onlyDiff {
		filter = " · only different"
	}
	head := stTitle.Render("Fuzzer") + "  " + state.Render(string(st.State)) +
		stMuted.Render(fmt.Sprintf("  %d/%d · %d different · %d errors · by %s%s", st.Results, st.Total, st.Diffs, st.Errors, fuzzSorts[v.sort], filter))
	line := ""
	if b, _ := v.attack.Baseline(); len(b.Statuses) > 0 {
		length := formatByteSize(b.MinLen)
		if b.MaxLen != b.MinLen {
			length += "–" + formatByteSize(b.MaxLen)
		}
		line = stMuted.Render(fmt.Sprintf("Baseline: status %s · %s · up to %s", strings.Trim(fmt.Sprint(b.Statuses), "[]"), length, b.MaxTime.Round(time.Millisecond)))
	}
	if st.Reason != "" {
		line = stErr.Render(sanitizeForTUI(st.Reason))
		if st.State == fuzzer.Paused {
			line += stMuted.Render("  space: continue")
		}
	}
	w := max(40, v.width)
	payloadW := clamp(w/3, 12, 48)
	row := func(num, payload, status, length, took, diff, match string) string {
		return fmt.Sprintf("%6s  %s  %-6s %9s %8s  %s  %s", num, padRight(truncate(payload, payloadW), payloadW), status, length, took, padRight(diff, 13), match)
	}
	out := []string{truncate(head, w), truncate(line, w), stHeader.Render(truncate(row("#", "Payload", "Status", "Length", "Time", "Different", "Grep"), w))}
	if len(v.rows) == 0 {
		return strings.Join(append(out, stMuted.Render("  No results to show yet.")), "\n")
	}
	from, to := listWindow(len(v.rows), v.cursor, max(1, v.height-len(out)))
	for i := from; i < to; i++ {
		r := v.results[v.rows[i]]
		payload := sanitizeForTUI(strings.ReplaceAll(r.Payload, "\t", " "))
		text := row(strconv.Itoa(r.Index+1), payload, "–", "–", "–", "error", sanitizeForTUI(r.Err))
		if r.Err == "" {
			length := strconv.Itoa(r.Length)
			if r.Truncated {
				length = ">" + length
			}
			text = row(strconv.Itoa(r.Index+1), payload, strconv.Itoa(r.Status), length, r.Time.Round(time.Millisecond).String(),
				diffLabels(r), sanitizeForTUI(strings.ReplaceAll(r.Match, "\n", " ")))
		}
		text = truncate(text, w)
		switch {
		case i == v.cursor:
			text = stSel.Render(padRight(text, w))
		case r.Err != "":
			text = stErr.Render(text)
		case r.Interesting():
			text = stWarn.Render(text)
		}
		out = append(out, text)
	}
	return strings.Join(out, "\n")
}
