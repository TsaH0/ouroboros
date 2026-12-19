package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// repHist is one send in a tab's history.
type repHist struct {
	edits  repeater.Edits
	resp   *model.Message
	err    error
	dur    time.Duration
	timing string
	flow   *model.Flow
}

type repTab struct {
	id      string
	name    string
	m       RepeaterModel
	hist    []repHist
	histIdx int // index shown; len(hist)-1 after a send
	pending *repeater.Edits
}

// repeaterTabsView is workspace 3: several Repeater tabs, each with its own
// send history (< and > step through it, restoring request and response).
type repeaterTabsView struct {
	toolBase
	tabs []*repTab
	cur  int
	seq  int
}

func newRepeaterTabsView(id string) *repeaterTabsView {
	return &repeaterTabsView{toolBase: toolBase{id: id}}
}

// AddTab opens a new tab for flow (nil = blank) and selects it.
func (v *repeaterTabsView) AddTab(flow *model.Flow) {
	v.seq++
	name := fmt.Sprintf("%d", v.seq)
	if flow != nil && flow.Request != nil {
		name = fmt.Sprintf("%d %s", v.seq, truncate(compactPath(flow.Request.URL), 18))
	}
	m := NewRepeaterModel(flow, v.width, max(10, v.height-2))
	v.tabs = append(v.tabs, &repTab{id: fmt.Sprintf("%s#%d", v.id, v.seq), name: name, m: m, histIdx: -1})
	v.cur = len(v.tabs) - 1
}

func (v *repeaterTabsView) tab() *repTab {
	if len(v.tabs) == 0 {
		return nil
	}
	return v.tabs[v.cur]
}

func (v *repeaterTabsView) Title() string { return "Repeater" }
func (v *repeaterTabsView) HelpText() string {
	if t := v.tab(); t != nil && t.m.editing {
		return "esc: normal  tab: field  f5/ctrl+j: send"
	}
	return "s/enter: send  i: edit  [/]: tab  t: new tab  X: close tab  </>: history  H: HTTP/2  R: redirects  ^e: $EDITOR"
}
func (v *repeaterTabsView) IsEditing() bool {
	t := v.tab()
	return t != nil && (t.m.editing || t.m.scopeBlocked)
}
func (v *repeaterTabsView) OwnsKey(k string) bool { return k == "i" }

func (v *repeaterTabsView) Resize(w, h int) {
	v.toolBase.Resize(w, h)
	for _, t := range v.tabs {
		t.m.width, t.m.height = w, max(10, h-2)
	}
}

// SelectedFlow is the last recorded send of the current tab, or its source.
func (v *repeaterTabsView) SelectedFlow() *model.Flow {
	t := v.tab()
	if t == nil {
		return nil
	}
	if t.histIdx >= 0 && t.histIdx < len(t.hist) && t.hist[t.histIdx].flow != nil {
		return t.hist[t.histIdx].flow
	}
	f := &model.Flow{Request: &model.Message{}}
	if t.m.flow != nil {
		c := *t.m.flow
		f = &c
	}
	e := t.m.currentEdits()
	f.Request = &model.Message{Method: e.Method, URL: e.URL, Headers: e.Headers, Body: e.Body, HTTPVersion: "HTTP/1.1"}
	f.Response = t.m.resp
	return f
}

// LoadRequest replaces the current tab's request (used by $EDITOR).
func (v *repeaterTabsView) LoadRequest(r *model.Message) {
	if t := v.tab(); t != nil {
		t.m.loadRequest(r)
	}
}

func (v *repeaterTabsView) showHist(t *repTab, i int) {
	if i < 0 || i >= len(t.hist) {
		return
	}
	t.histIdx = i
	h := t.hist[i]
	t.m.loadRequest(&model.Message{Method: h.edits.Method, URL: h.edits.URL, Headers: h.edits.Headers, Body: h.edits.Body})
	t.m.respDuration, t.m.timing = h.dur, h.timing
	setRepeaterResponse(&t.m, h.resp, h.err)
}

func (v *repeaterTabsView) Update(msg tea.Msg) (workspace.View, tea.Cmd) {
	switch r := msg.(type) {
	case repeaterResultMsg:
		for _, t := range v.tabs {
			if t.id != r.origin {
				continue
			}
			t.m, _ = t.m.Update(r)
			h := repHist{resp: r.resp, err: r.err, dur: r.duration, timing: r.timing, flow: r.flow}
			if t.pending != nil {
				h.edits = *t.pending
				t.pending = nil
			} else {
				h.edits = t.m.currentEdits()
			}
			t.hist = append(t.hist, h)
			t.histIdx = len(t.hist) - 1
		}
		return v, nil
	case repeaterScopeBlockMsg:
		for _, t := range v.tabs {
			if t.id == r.origin {
				t.m, _ = t.m.Update(r)
			}
		}
		return v, nil
	}
	t := v.tab()
	if t == nil {
		if k, ok := msg.(tea.KeyPressMsg); ok && (k.String() == "t" || k.String() == "enter") {
			v.AddTab(nil)
		}
		return v, nil
	}
	if k, ok := msg.(tea.KeyPressMsg); ok && !t.m.editing && !t.m.scopeBlocked {
		switch k.String() {
		case "]":
			v.cur = (v.cur + 1) % len(v.tabs)
			return v, nil
		case "[":
			v.cur = (v.cur + len(v.tabs) - 1) % len(v.tabs)
			return v, nil
		case "t":
			src := t.m.flow
			v.AddTab(src)
			if src != nil {
				v.tab().m.loadRequest(v.SelectedFlowRequest(t))
			}
			return v, nil
		case "X":
			v.tabs = append(v.tabs[:v.cur], v.tabs[v.cur+1:]...)
			v.cur = clampCursor(v.cur, len(v.tabs))
			return v, nil
		case "q":
			if len(v.tabs) > 1 {
				v.tabs = append(v.tabs[:v.cur], v.tabs[v.cur+1:]...)
				v.cur = clampCursor(v.cur, len(v.tabs))
				return v, nil
			}
		case "<", ",":
			v.showHist(t, t.histIdx-1)
			return v, nil
		case ">", ".":
			v.showHist(t, t.histIdx+1)
			return v, nil
		case "H":
			t.m.http2 = !t.m.http2
			if t.m.http2 {
				t.m.statusNote = "HTTP/2: ON"
			} else {
				t.m.statusNote = "HTTP/2: OFF"
			}
			return v, nil
		}
	}
	wasSending := t.m.sending
	var cmd tea.Cmd
	t.m, cmd = t.m.Update(msg)
	if t.m.sending && !wasSending {
		// Record what is being sent now, on the UI goroutine; the command
		// itself runs on another goroutine.
		e := t.m.currentEdits()
		t.pending = &e
	}
	return v, stampRepeaterOrigin(cmd, t.id)
}

// SelectedFlowRequest returns tab t's request as currently edited.
func (v *repeaterTabsView) SelectedFlowRequest(t *repTab) *model.Message {
	e := t.m.currentEdits()
	return &model.Message{Method: e.Method, URL: e.URL, Headers: e.Headers, Body: e.Body}
}

func (v *repeaterTabsView) View() string {
	if len(v.tabs) == 0 {
		return stTitle.Render("Repeater") + "\n\n" + stMuted.Render("No tabs. Send a flow here with ^s (or r for a quick floating Repeater), or press t for a blank tab.")
	}
	var bar []string
	for i, t := range v.tabs {
		label := " " + sanitizeForTUI(t.name) + " "
		if i == v.cur {
			bar = append(bar, stSel.Render(label))
		} else {
			bar = append(bar, stMuted.Render(label))
		}
	}
	t := v.tab()
	pos := ""
	if len(t.hist) > 0 {
		pos = stMuted.Render(fmt.Sprintf("  history %d/%d", t.histIdx+1, len(t.hist)))
	}
	proto := stMuted.Render("  h1")
	if t.m.http2 {
		proto = stOK.Render("  h2")
	}
	return strings.Join(bar, "│") + proto + pos + "\n" + t.m.View().Content
}
