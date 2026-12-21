package tui

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/codec"
	"github.com/TsaH0/ouroboros/internal/diff"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/sequencer"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// --------------------------------------------------------------- Decoder --

// decoderView is workspace 6: an input plus a chain of named transforms
// (encode/decode/hash/JWT), showing every intermediate result.
type decoderView struct {
	toolBase
	input   textarea.Model
	editing bool
	steps   []string
	picking bool
	pick    textinput.Model
	pickIdx int
	result  []codec.Step
	guesses map[string]string // shown while no transform is chosen
	err     error

	// The widget cannot hold every byte (tabs, control characters), so the
	// loaded input is used until its text is edited.
	loaded []byte
	shown  string
}

func newDecoderView(id string) *decoderView {
	in := newTextarea("paste or type input (i to edit, esc when done)")
	in.ShowLineNumbers = false
	p := textinput.New()
	p.Prompt = "transform: "
	return &decoderView{toolBase: toolBase{id: id}, input: in, pick: p}
}

func (v *decoderView) Title() string { return "Decoder" }
func (v *decoderView) HelpText() string {
	if v.editing {
		return "esc: done editing"
	}
	if v.picking {
		return "type to filter  ↑/↓: select  enter: add  esc: cancel"
	}
	return "i: edit input  a: add transform  x: remove last  c: clear chain  y: copy output"
}
func (v *decoderView) IsEditing() bool       { return v.editing || v.picking }
func (v *decoderView) OwnsKey(k string) bool { return k == "i" }

// SetInput replaces the input (Send-To Decoder).
func (v *decoderView) SetInput(b []byte) {
	v.input.SetValue(string(b))
	v.loaded, v.shown = b, v.input.Value()
	v.run()
}

func (v *decoderView) data() []byte {
	if text := v.input.Value(); v.loaded == nil || text != v.shown {
		return []byte(text)
	}
	return v.loaded
}

func (v *decoderView) run() {
	in := v.data()
	v.result, v.err = codec.Chain(in, v.steps...)
	v.guesses = nil
	if len(v.steps) == 0 && len(in) > 0 {
		v.guesses = codec.Smart(string(in))
	}
}

func (v *decoderView) matches() []string {
	q := strings.ToLower(strings.TrimSpace(v.pick.Value()))
	var out []string
	for _, n := range codec.Names() {
		if q == "" || strings.Contains(n, q) {
			out = append(out, n)
		}
	}
	return out
}

func (v *decoderView) Resize(w, h int) {
	v.toolBase.Resize(w, h)
	v.input.SetWidth(max(20, w-2))
	v.input.SetHeight(max(3, h/4))
}

func (v *decoderView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	switch e := m.(type) {
	case tea.PasteMsg:
		if v.picking {
			var cmd tea.Cmd
			v.pick, cmd = v.pick.Update(m)
			return v, cmd
		}
		var cmd tea.Cmd
		v.input, cmd = v.input.Update(m)
		v.run()
		return v, cmd
	case tea.KeyPressMsg:
		k := e.String()
		if v.editing {
			if k == "esc" {
				v.editing = false
				v.input.Blur()
				return v, nil
			}
			var cmd tea.Cmd
			v.input, cmd = v.input.Update(e)
			v.run()
			return v, cmd
		}
		if v.picking {
			ms := v.matches()
			switch k {
			case "esc":
				v.picking = false
				v.pick.Blur()
			case "enter":
				if len(ms) > 0 {
					v.steps = append(v.steps, ms[clampCursor(v.pickIdx, len(ms))])
					v.run()
				}
				v.picking = false
				v.pick.Blur()
			case "down", "ctrl+n":
				v.pickIdx = clampCursor(v.pickIdx+1, len(ms))
			case "up", "ctrl+p":
				v.pickIdx = clampCursor(v.pickIdx-1, len(ms))
			default:
				var cmd tea.Cmd
				v.pick, cmd = v.pick.Update(e)
				v.pickIdx = 0
				return v, cmd
			}
			return v, nil
		}
		switch k {
		case "i", "enter":
			v.editing = true
			return v, v.input.Focus()
		case "a", "+":
			v.picking = true
			v.pick.SetValue("")
			v.pickIdx = 0
			return v, v.pick.Focus()
		case "x", "backspace":
			if len(v.steps) > 0 {
				v.steps = v.steps[:len(v.steps)-1]
				v.run()
			}
		case "c":
			v.steps = nil
			v.run()
		case "y":
			out := v.output()
			if err := copyToClipboard(string(out)); err != nil {
				return v, toast("Clipboard unavailable in this terminal")
			}
			return v, toast("✓ Copied %d bytes", len(out))
		}
	}
	return v, nil
}

func (v *decoderView) output() []byte {
	if len(v.result) == 0 {
		return v.data()
	}
	return v.result[len(v.result)-1].Output
}

func showBytes(b []byte, maxLines int) string {
	s := string(b)
	if !codec.IsPrintable(b) {
		s = hexDump(b, 16, previewBodyLimit)
	}
	s = sanitizeForTUI(s)
	lines := strings.Split(s, "\n")
	if len(lines) > maxLines {
		lines = append(lines[:maxLines], stMuted.Render(fmt.Sprintf("… %d more lines", len(lines)-maxLines)))
	}
	return strings.Join(lines, "\n")
}

func (v *decoderView) View() string {
	var b strings.Builder
	b.WriteString(stTitle.Render("Decoder") + stMuted.Render("  input → "+strings.Join(append([]string{}, v.steps...), " → ")) + "\n")
	if v.editing {
		b.WriteString(v.input.View() + "\n")
	} else {
		b.WriteString(showBytes(v.data(), max(2, v.height/5)) + "\n")
	}
	if v.picking {
		b.WriteString(v.pick.View() + "\n")
		ms := v.matches()
		rows := make([]string, len(ms))
		for i, n := range ms {
			t, _ := codec.Get(n)
			rows[i] = fmt.Sprintf("%-18s %s", n, stMuted.Render(t.Desc))
		}
		b.WriteString(renderRows(rows, clampCursor(v.pickIdx, len(ms)), max(3, v.height/2), v.width))
		return b.String()
	}
	per := max(2, (v.height-v.height/5-4)/max(1, len(v.result)))
	for i, st := range v.result {
		b.WriteString(strings.Repeat("─", 2) + " " + stHeader.Render(fmt.Sprintf("%d. %s", i+1, st.Name)) + "\n")
		if st.Err != nil {
			b.WriteString(stErr.Render(st.Err.Error()) + "\n")
			continue
		}
		b.WriteString(showBytes(st.Output, per) + "\n")
	}
	if v.err != nil && len(v.result) == 0 {
		b.WriteString(stErr.Render(v.err.Error()) + "\n")
	}
	if len(v.guesses) > 0 {
		b.WriteString(stMuted.Render("── smart decode") + "\n")
		for _, k := range sortedKeys(v.guesses) {
			b.WriteString(stHeader.Render(k+": ") + showBytes([]byte(v.guesses[k]), 4) + "\n")
		}
	}
	return b.String()
}

// -------------------------------------------------------------- Comparer --

// comparerView is workspace 7: diff two messages by line, word or byte.
type comparerView struct {
	toolBase
	a, b         []byte
	aName, bName string
	mode         int // 0 lines, 1 words, 2 bytes
	scroll       int
	diff         *diff.Result // of a and b in this mode; nil = not computed yet
}

var comparerModes = []string{"lines", "words", "bytes"}

func newComparerView(id string) *comparerView { return &comparerView{toolBase: toolBase{id: id}} }

func (v *comparerView) Title() string { return "Comparer" }
func (v *comparerView) HelpText() string {
	return "m: mode (lines/words/bytes)  w: swap  j/k: scroll  c: clear  (^s from a flow fills A then B)"
}
func (v *comparerView) IsEditing() bool { return false }

// Set fills slot A (slot 0) or B (slot 1); slot -1 fills A if empty, else B.
func (v *comparerView) Set(slot int, name string, data []byte) {
	if slot < 0 {
		slot = 0
		if v.a != nil {
			slot = 1
		}
	}
	if slot == 0 {
		v.a, v.aName = data, name
	} else {
		v.b, v.bName = data, name
	}
	v.scroll, v.diff = 0, nil
}

func (v *comparerView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	if e, ok := m.(tea.KeyPressMsg); ok {
		switch e.String() {
		case "m":
			v.mode = (v.mode + 1) % len(comparerModes)
			v.diff = nil
		case "w":
			v.a, v.b, v.aName, v.bName = v.b, v.a, v.bName, v.aName
			v.diff = nil
		case "c":
			v.a, v.b, v.aName, v.bName = nil, nil, "", ""
			v.diff = nil
		case "j", "down":
			v.scroll++
		case "k", "up":
			v.scroll = max(0, v.scroll-1)
		case "g":
			v.scroll = 0
		}
	}
	return v, nil
}

func (v *comparerView) result() diff.Result {
	switch v.mode {
	case 1:
		return diff.Words(string(v.a), string(v.b))
	case 2:
		return diff.Bytes(v.a, v.b)
	}
	return diff.Lines(string(v.a), string(v.b))
}

func (v *comparerView) View() string {
	head := stTitle.Render("Comparer") + stMuted.Render("  mode: "+comparerModes[v.mode])
	slot := func(n string, d []byte) string {
		if d == nil {
			return stMuted.Render("(empty)")
		}
		return sanitizeForTUI(n) + stMuted.Render(fmt.Sprintf(" %s", formatByteSize(len(d))))
	}
	head += "\nA: " + slot(v.aName, v.a) + "\nB: " + slot(v.bName, v.b)
	if v.a == nil || v.b == nil {
		return head + "\n\n" + stMuted.Render("Send two requests or responses here with ^s (Send-To → Comparer).")
	}
	if v.diff == nil {
		r := v.result()
		v.diff = &r
	}
	r := *v.diff
	summary := fmt.Sprintf("+%d −%d", r.Added, r.Removed)
	if r.Identical {
		summary = stOK.Render("identical")
	}
	if r.Approximate {
		summary += stWarn.Render("  (large input: approximate diff)")
	}
	var body strings.Builder
	for _, c := range r.Chunks {
		text := sanitizeForTUI(c.Text)
		if v.mode == 2 {
			text = fmt.Sprintf("%x", c.Text)
		}
		switch c.Op {
		case diff.Insert:
			body.WriteString(renderMarked(text, stAdd))
		case diff.Delete:
			body.WriteString(renderMarked(text, stDel))
		default:
			body.WriteString(text)
		}
		if v.mode == 0 && !strings.HasSuffix(c.Text, "\n") {
			body.WriteString("\n")
		}
	}
	lines := strings.Split(body.String(), "\n")
	v.scroll = min(v.scroll, max(0, len(lines)-1))
	h := max(3, v.height-5)
	end := min(len(lines), v.scroll+h)
	return head + "\n" + summary + "\n" + strings.Join(lines[v.scroll:end], "\n")
}

// renderMarked styles each line separately so a highlight never spans a
// newline (which would smear the background across the pane).
func renderMarked(s string, st interface{ Render(...string) string }) string {
	parts := strings.Split(s, "\n")
	for i, p := range parts {
		if p != "" {
			parts[i] = st.Render(p)
		}
	}
	return strings.Join(parts, "\n")
}

// ------------------------------------------------------------- Sequencer --

// sequencerView analyses token randomness from tokens already captured in
// history (no new traffic is generated) or pasted by hand.
type sequencerView struct {
	toolBase
	st      store.Store
	src     textinput.Model
	editing bool
	manual  textarea.Model
	pasting bool
	report  *sequencer.Report
	count   int
	err     error
	scroll  int
	run     int  // number of the latest analysis
	loading bool // reading the history
}

// sequencerTokensMsg carries the tokens found in the history.
type sequencerTokensMsg struct {
	viewID string
	run    int
	tokens []string
	err    error
}

func newSequencerView(st store.Store, id string) *sequencerView {
	in := textinput.New()
	in.Prompt = "source: "
	in.Placeholder = "cookie:SESSIONID | header:X-Token | regex:token=(\\w+)"
	ta := newTextarea("one token per line")
	ta.ShowLineNumbers = false
	return &sequencerView{toolBase: toolBase{id: id}, st: st, src: in, manual: ta}
}

func (v *sequencerView) Title() string { return "Sequencer" }
func (v *sequencerView) HelpText() string {
	if v.pasting {
		return "paste tokens, one per line  ctrl+j/f5: analyze  esc: cancel"
	}
	return "e: edit source  enter: analyze captured history  p: paste tokens  j/k: scroll"
}
func (v *sequencerView) IsEditing() bool       { return v.editing || v.pasting }
func (v *sequencerView) OwnsKey(k string) bool { return k == "i" }

// SetSourceFromFlow proposes a source from a flow's first Set-Cookie.
func (v *sequencerView) SetSourceFromFlow(f *model.Flow) {
	if f == nil || f.Response == nil {
		return
	}
	for _, sc := range f.Response.Headers["Set-Cookie"] {
		if name, _, ok := strings.Cut(sc, "="); ok {
			v.src.SetValue("cookie:" + strings.TrimSpace(name))
			return
		}
	}
}

func (v *sequencerView) source() (*sequencer.Source, error) {
	kind, rest, ok := strings.Cut(strings.TrimSpace(v.src.Value()), ":")
	if !ok {
		return nil, fmt.Errorf("source must be cookie:NAME, header:NAME or regex:PATTERN")
	}
	s := &sequencer.Source{Kind: kind, Name: rest}
	if kind == "regex" {
		s.Name, s.Regex = "", rest
	}
	return s, s.Compile()
}

// analyzeHistory collects the tokens off the UI goroutine: reading thousands
// of responses takes a while.
func (v *sequencerView) analyzeHistory() tea.Cmd {
	v.report, v.err, v.scroll, v.count = nil, nil, 0, 0
	v.run++
	v.loading = false
	src, err := v.source()
	if err != nil {
		v.err = err
		return nil
	}
	v.loading = true
	st, res := v.st, sequencerTokensMsg{viewID: v.id, run: v.run}
	return func() tea.Msg {
		page, err := st.QueryFlows(bg(), store.FlowQuery{Limit: 5000})
		if err != nil {
			res.err = err
			return res
		}
		for _, s := range page.Flows {
			f, err := st.GetFlow(bg(), s.ID)
			if err != nil {
				res.err = err
				return res
			}
			if f == nil || f.Response == nil {
				continue // deleted meanwhile, or never answered
			}
			if t := src.Extract(f.Response); t != "" {
				res.tokens = append(res.tokens, t)
			}
		}
		return res
	}
}

func (v *sequencerView) analyze(tokens []string) {
	v.scroll = 0
	v.count = len(tokens)
	v.report, v.err = sequencer.Analyze(tokens)
}

func (v *sequencerView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	switch e := m.(type) {
	case sequencerTokensMsg:
		if e.viewID != v.id || e.run != v.run {
			return v, nil // another view's, or superseded
		}
		v.loading = false
		if v.err = e.err; e.err == nil {
			v.analyze(e.tokens)
		}
	case tea.PasteMsg:
		var cmd tea.Cmd
		if v.pasting {
			v.manual, cmd = v.manual.Update(m)
		} else if v.editing {
			v.src, cmd = v.src.Update(m)
		}
		return v, cmd
	case tea.KeyPressMsg:
		k := e.String()
		if v.pasting {
			switch k {
			case "esc":
				v.pasting = false
				v.manual.Blur()
			case "ctrl+j", "f5":
				v.pasting = false
				v.manual.Blur()
				var tokens []string
				for _, l := range strings.Split(v.manual.Value(), "\n") {
					if l = strings.TrimSpace(l); l != "" {
						tokens = append(tokens, l)
					}
				}
				v.run++ // a running history search is no longer wanted
				v.loading = false
				v.analyze(tokens)
			default:
				var cmd tea.Cmd
				v.manual, cmd = v.manual.Update(e)
				return v, cmd
			}
			return v, nil
		}
		if v.editing {
			switch k {
			case "esc", "enter":
				v.editing = false
				v.src.Blur()
				if k == "enter" {
					return v, v.analyzeHistory()
				}
			default:
				var cmd tea.Cmd
				v.src, cmd = v.src.Update(e)
				return v, cmd
			}
			return v, nil
		}
		switch k {
		case "e", "i":
			v.editing = true
			return v, v.src.Focus()
		case "enter":
			return v, v.analyzeHistory()
		case "p":
			v.pasting = true
			v.manual.SetWidth(max(20, v.width-2))
			v.manual.SetHeight(max(3, v.height-6))
			return v, v.manual.Focus()
		case "j", "down":
			v.scroll++
		case "k", "up":
			v.scroll = max(0, v.scroll-1)
		}
	}
	return v, nil
}

func (v *sequencerView) View() string {
	head := stTitle.Render("Sequencer") + stMuted.Render("  token randomness from captured traffic") + "\n" + v.src.View()
	if v.pasting {
		return head + "\n" + v.manual.View()
	}
	if v.loading {
		return head + "\n\n" + stMuted.Render("Reading captured responses…")
	}
	if v.err != nil {
		return head + "\n\n" + stErr.Render(sanitizeForTUI(v.err.Error())) + stMuted.Render(fmt.Sprintf("\n(%d tokens found; need at least %d)", v.count, sequencer.MinSample))
	}
	if v.report == nil {
		return head + "\n\n" + stMuted.Render("Set a source and press enter to analyse every matching token in history,\nor press p to paste tokens.")
	}
	lines := strings.Split(sanitizeForTUI(v.report.Summary()), "\n")
	v.scroll = min(v.scroll, max(0, len(lines)-1))
	end := min(len(lines), v.scroll+max(3, v.height-4))
	return head + "\n\n" + strings.Join(lines[v.scroll:end], "\n")
}
