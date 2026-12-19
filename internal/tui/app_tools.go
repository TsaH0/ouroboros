package tui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// responseInterceptController is the optional part of the proxy that pauses
// responses. *proxy.Proxy implements it.
type responseInterceptController interface {
	IsResponseInterceptPending(id string) bool
	HandleResponseCommand(msg.ForwardInterceptedResponse)
	HandleResponseCommandDrop(msg.DropInterceptedResponse)
}

// SetEngine attaches the engine: the new tool workspaces, recorded Repeater
// sends with timing, and response interception become available.
func (m *AppModel) SetEngine(e *engine.Engine) {
	m.eng = e
	if e != nil {
		m.repeaterSvc = e.Repeater
		if e.Recon != nil {
			m.reconMgr = e.Recon
		}
	}
}

// workspaceSlots are the fixed numbered workspaces.
var workspaceSlots = []struct {
	key, name, title string
}{
	{"1", "Target", "Target"},
	{"2", "Proxy", "HTTP History"},
	{"3", "Repeater", "Repeater"},
	{"4", "Intercept", "Intercept"},
	{"5", "Issues", "Issues"},
	{"6", "Decoder", "Decoder"},
	{"7", "Comparer", "Comparer"},
	{"8", "Logger", "Logger"},
	{"9", "Scope", "Scope"},
}

// findView returns the first pane whose view satisfies match.
func (m *AppModel) findView(match func(workspace.View) bool) *workspace.Pane {
	if m.ws == nil || m.ws.Layout() == nil {
		return nil
	}
	for _, p := range m.ws.Layout().Panes() {
		if match(p.View) {
			return p
		}
	}
	return nil
}

// focusOrOpen focuses an existing view of a kind or opens a new pane.
func (m *AppModel) focusOrOpen(match func(workspace.View) bool, create func() workspace.View) (workspace.View, tea.Cmd) {
	if p := m.findView(match); p != nil {
		m.ws.FocusPane(p.ID)
		return p.View, nil
	}
	v := create()
	if m.ws.Layout() == nil {
		p := m.ws.AddPane(v)
		m.ws.Update(tea.WindowSizeMsg{Width: m.width, Height: max(6, m.height-1)})
		return p.View, p.View.Init()
	}
	p := m.ws.SplitHSplit(v)
	return p.View, p.View.Init()
}

func is[T any](v workspace.View) bool { _, ok := v.(T); return ok }

func (m *AppModel) openTarget() (*targetView, tea.Cmd) {
	v, cmd := m.focusOrOpen(is[*targetView], func() workspace.View { return newTargetView(m.eng, m.nextViewID("target")) })
	return v.(*targetView), cmd
}

func (m *AppModel) openRepeaterTabs() (*repeaterTabsView, tea.Cmd) {
	v, cmd := m.focusOrOpen(is[*repeaterTabsView], func() workspace.View { return newRepeaterTabsView(m.nextViewID("repeater-tabs")) })
	return v.(*repeaterTabsView), cmd
}

func (m *AppModel) openIssues() tea.Cmd {
	_, cmd := m.focusOrOpen(is[*issuesView], func() workspace.View { return newIssuesView(m.store, m.nextViewID("issues")) })
	return cmd
}

func (m *AppModel) openDecoder() (*decoderView, tea.Cmd) {
	v, cmd := m.focusOrOpen(is[*decoderView], func() workspace.View { return newDecoderView(m.nextViewID("decoder")) })
	return v.(*decoderView), cmd
}

func (m *AppModel) openComparer() (*comparerView, tea.Cmd) {
	v, cmd := m.focusOrOpen(is[*comparerView], func() workspace.View { return newComparerView(m.nextViewID("comparer")) })
	return v.(*comparerView), cmd
}

func (m *AppModel) openLogger() tea.Cmd {
	_, cmd := m.focusOrOpen(is[*loggerView], func() workspace.View { return newLoggerView(m.eng, m.nextViewID("logger")) })
	return cmd
}

func (m *AppModel) openSequencer() (*sequencerView, tea.Cmd) {
	v, cmd := m.focusOrOpen(is[*sequencerView], func() workspace.View { return newSequencerView(m.store, m.nextViewID("sequencer")) })
	return v.(*sequencerView), cmd
}

func (m *AppModel) openSettings(tab int) tea.Cmd {
	v, cmd := m.focusOrOpen(is[*settingsView], func() workspace.View { return newSettingsView(m.eng, m.nextViewID("settings"), tab) })
	sv := v.(*settingsView)
	sv.tab, sv.cursor = tab, 0
	return cmd
}

func (m *AppModel) focusOrOpenHistory() tea.Cmd {
	if p := m.findView(is[*HistoryModel]); p != nil {
		m.ws.FocusPane(p.ID)
		return nil
	}
	return m.openHistoryPane()
}

// openWorkspace handles the 1–9 keys.
func (m *AppModel) openWorkspace(k string) tea.Cmd {
	switch k {
	case "1":
		_, cmd := m.openTarget()
		return cmd
	case "2":
		return m.focusOrOpenHistory()
	case "3":
		_, cmd := m.openRepeaterTabs()
		return cmd
	case "4":
		return m.openInterceptPane()
	case "5":
		return m.openIssues()
	case "6":
		_, cmd := m.openDecoder()
		return cmd
	case "7":
		_, cmd := m.openComparer()
		return cmd
	case "8":
		return m.openLogger()
	case "9":
		return m.focusOrOpenScopePane()
	}
	return nil
}

// focusedFlowSource returns the focused (or floating) view's flow source.
func (m *AppModel) focusedFlowSource() flowSource {
	if m.floating != nil {
		if s, ok := m.floating.(flowSource); ok {
			return s
		}
		if dv, ok := m.floating.(*detailView); ok {
			return staticFlow{dv.flow}
		}
		if rv, ok := m.floating.(*repeaterView); ok {
			return staticFlow{repeaterFlow(rv.RepeaterModel)}
		}
	}
	if m.ws == nil {
		return nil
	}
	fp := m.ws.FocusedPane()
	if fp == nil {
		return nil
	}
	switch v := fp.View.(type) {
	case flowSource:
		return v
	case *detailView:
		return staticFlow{v.flow}
	case *repeaterView:
		return staticFlow{repeaterFlow(v.RepeaterModel)}
	}
	return nil
}

type staticFlow struct{ f *model.Flow }

func (s staticFlow) SelectedFlow() *model.Flow { return s.f }

func repeaterFlow(r *RepeaterModel) *model.Flow {
	f := &model.Flow{}
	if r.flow != nil {
		c := *r.flow
		f = &c
	}
	e := r.currentEdits()
	f.Request = &model.Message{Method: e.Method, URL: e.URL, Headers: e.Headers, Body: e.Body, HTTPVersion: "HTTP/1.1"}
	f.Response = r.resp
	return f
}

func (m *AppModel) sendToRepeater(f *model.Flow) tea.Cmd {
	rv, cmd := m.openRepeaterTabs()
	rv.AddTab(f)
	rv.Resize(rv.width, rv.height)
	return tea.Batch(cmd, toast("→ Repeater tab %d", len(rv.tabs)))
}

func (m *AppModel) sendToComparer(slot int, f *model.Flow, request bool) tea.Cmd {
	cv, cmd := m.openComparer()
	name := f.Request.Method + " " + compactPath(f.Request.URL)
	var data []byte
	if request {
		data = f.Request.WireBytes(true)
		name = "request " + name
	} else {
		if f.Response == nil {
			return toast("Flow has no response")
		}
		data = f.Response.WireBytes(false)
		name = fmt.Sprintf("response %d %s", f.Response.StatusCode, name)
	}
	cv.Set(slot, name, data)
	return cmd
}

func (m *AppModel) sendToDecoder(msgPart *model.Message) tea.Cmd {
	if msgPart == nil {
		return toast("Nothing to decode")
	}
	dv, cmd := m.openDecoder()
	dv.SetInput(msgPart.Body)
	return cmd
}

func (m *AppModel) sendToSequencer(f *model.Flow) tea.Cmd {
	sv, cmd := m.openSequencer()
	sv.SetSourceFromFlow(f)
	return cmd
}

func (m *AppModel) openInspector(f *model.Flow) tea.Cmd {
	if f == nil {
		return toast("Nothing selected to inspect")
	}
	return m.openFloating(newInspectorView(f, m.nextViewID("inspector")))
}

// runRepeaterSend performs a Repeater send through the engine (recorded,
// timed, session rules applied).
func (m *AppModel) runRepeaterSend(v repeaterSendMsg) tea.Cmd {
	svc := m.eng.Repeater
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		res, err := svc.Send(ctx, v.flow, v.edits, v.http2, v.override)
		if errors.Is(err, repeater.ErrOutOfScope) {
			return repeaterScopeBlockMsg{origin: v.origin}
		}
		if err != nil {
			return repeaterResultMsg{err: err, origin: v.origin}
		}
		return repeaterResultMsg{resp: res.Response, duration: res.Timing.Total, timing: res.Timing.String(), flow: res.Flow, origin: v.origin}
	}
}

// handleEditorDone applies text edited in $EDITOR.
func (m *AppModel) handleEditorDone(v editorDoneMsg) tea.Cmd {
	if v.err != nil {
		return toast("✗ %v", v.err)
	}
	switch v.target {
	case editTargetResponse:
		edited, err := parseEditedResponse(v.data)
		if err != nil {
			return toast("✗ %v (response still paused)", err)
		}
		if rc, ok := m.proxy.(responseInterceptController); ok && v.flow != nil {
			rc.HandleResponseCommand(msg.ForwardInterceptedResponse{FlowID: v.flow.ID, Edited: edited})
		}
		if m.interceptModel != nil && v.flow != nil {
			m.interceptModel.RemoveFlow(v.flow.ID)
		}
		return toast("✓ Forwarded edited response")
	}
	req, err := parseEditedRequest(v.data, v.flow)
	if err != nil {
		return toast("✗ %v", err)
	}
	if v.target == editTargetCurrentTab {
		if p := m.findView(is[*repeaterTabsView]); p != nil {
			p.View.(*repeaterTabsView).LoadRequest(req)
			return toast("✓ Request updated from editor")
		}
	}
	nf := &model.Flow{Request: req}
	if v.flow != nil {
		c := *v.flow
		c.Request, c.Response = req, nil
		nf = &c
	}
	return m.sendToRepeater(nf)
}

// handleEditorKey is Ctrl+E: edit the current request in $EDITOR.
func (m *AppModel) handleEditorKey() tea.Cmd {
	if m.ws != nil && m.floating == nil {
		if fp := m.ws.FocusedPane(); fp != nil {
			if rt, ok := fp.View.(*repeaterTabsView); ok {
				if f := rt.SelectedFlow(); f != nil {
					return m.editFlowInEditor(f, editTargetCurrentTab)
				}
				return nil
			}
			if im, ok := fp.View.(*InterceptModel); ok {
				f := im.SelectedFlow()
				if f != nil && im.IsResponse(f.ID) && f.Response != nil {
					return openInEditor(f.Response.WireBytes(false), editTargetResponse, f)
				}
			}
		}
	}
	src := m.focusedFlowSource()
	if src == nil {
		return toast("Nothing selected to edit")
	}
	return m.editFlowInEditor(src.SelectedFlow(), editTargetNewTab)
}

// ---------------------------------------------------------------- Palette --

type paletteCmd struct {
	name string
	desc string
	run  func(m *AppModel) tea.Cmd
}

func (m *AppModel) paletteCommands() []paletteCmd {
	cmds := []paletteCmd{}
	for _, s := range workspaceSlots {
		k := s.key
		cmds = append(cmds, paletteCmd{strings.ToLower(s.name), "Open workspace " + k + " " + s.name, func(m *AppModel) tea.Cmd { return m.openWorkspace(k) }})
	}
	cmds = append(cmds,
		paletteCmd{"recon", "Open Recon (passive subdomain/endpoint discovery)", func(m *AppModel) tea.Cmd { return m.openReconPane() }},
		paletteCmd{"sequencer", "Open Sequencer (token randomness)", func(m *AppModel) tea.Cmd { _, c := m.openSequencer(); return c }},
		paletteCmd{"match-replace", "Edit Match & Replace rules", func(m *AppModel) tea.Cmd { return m.openSettings(0) }},
		paletteCmd{"options", "Proxy & scanner options (HTTP/2, pass-through, upstream, response intercept)", func(m *AppModel) tea.Cmd { return m.openSettings(1) }},
		paletteCmd{"extensions", "Loaded Starlark extensions and their log", func(m *AppModel) tea.Cmd { return m.openSettings(2) }},
		paletteCmd{"intercept", "Toggle request interception (T)", func(m *AppModel) tea.Cmd { return m.toggleIntercept() }},
		paletteCmd{"send-to", "Send selected flow to… (Ctrl+S)", func(m *AppModel) tea.Cmd { return m.openSendTo() }},
		paletteCmd{"inspect", "Inspect selected flow (I)", func(m *AppModel) tea.Cmd {
			if s := m.focusedFlowSource(); s != nil {
				return m.openInspector(s.SelectedFlow())
			}
			return toast("Nothing selected")
		}},
		paletteCmd{"edit", "Edit selected request in $EDITOR (Ctrl+E)", func(m *AppModel) tea.Cmd { return m.handleEditorKey() }},
		paletteCmd{"zoom", "Zoom focused pane (z)", func(m *AppModel) tea.Cmd { m.ws.ToggleZoom(); return nil }},
		paletteCmd{"help", "Keyboard reference (?)", func(m *AppModel) tea.Cmd { m.showHelp = true; return nil }},
		paletteCmd{"w", "Save scope as project — :w <name>", nil},
		paletteCmd{"e", "Load project — :e <name>", nil},
		paletteCmd{"ls", "List saved projects", nil},
		paletteCmd{"clear", "Clear the screen (history stays in the database)", nil},
		paletteCmd{"wipe", "Delete all stored history (asks first)", nil},
		paletteCmd{"q", "Quit", nil},
	)
	return cmds
}

// paletteMatches ranks commands for the typed text: prefix matches first,
// then substring matches in the name or description.
func (m *AppModel) paletteMatches(input string) []paletteCmd {
	word := strings.ToLower(strings.TrimSpace(input))
	if i := strings.IndexByte(word, ' '); i >= 0 {
		word = word[:i]
	}
	all := m.paletteCommands()
	if word == "" {
		return all
	}
	type scored struct {
		c paletteCmd
		s int
	}
	var out []scored
	for _, c := range all {
		switch {
		case c.name == word:
			out = append(out, scored{c, 0})
		case strings.HasPrefix(c.name, word):
			out = append(out, scored{c, 1})
		case strings.Contains(c.name, word) || strings.Contains(strings.ToLower(c.desc), word):
			out = append(out, scored{c, 2})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].s < out[j].s })
	res := make([]paletteCmd, len(out))
	for i, s := range out {
		res[i] = s.c
	}
	return res
}

func (m AppModel) renderPalette() string {
	ms := m.paletteMatches(m.commandInput.Value())
	if len(ms) == 0 {
		return stMuted.Render(" no matching command")
	}
	lines := make([]string, len(ms))
	for i, c := range ms {
		lines[i] = fmt.Sprintf(" %-14s %s", c.name, stMuted.Render(c.desc))
	}
	return renderRows(lines, clampCursor(m.paletteIdx, len(ms)), 10, max(40, m.width-4))
}

func (m *AppModel) toggleIntercept() tea.Cmd {
	m.setInterceptEnabled(!m.interceptEnabled)
	if m.interceptEnabled {
		return toast("● Intercept ON — matching requests will pause in 4 Intercept")
	}
	return toast("○ Intercept OFF")
}

// overlayBox centers box over the pane area of content (keeping the last
// two lines, help and status bars, intact).
func (m AppModel) overlayBox(content, box string) string {
	overlay := lipgloss.Place(m.width, max(1, m.height-2), lipgloss.Center, lipgloss.Center, box)
	parts := strings.Split(content, "\n")
	tail := ""
	if len(parts) >= 2 {
		tail = "\n" + parts[len(parts)-2] + "\n" + parts[len(parts)-1]
		parts = parts[:len(parts)-2]
	}
	o := strings.Split(overlay, "\n")
	for i := range parts {
		if i < len(o) && strings.TrimSpace(o[i]) != "" {
			parts[i] = o[i]
		}
	}
	return strings.Join(parts, "\n") + tail
}

func modalBox(s string, w int) string {
	return lipgloss.NewStyle().Width(w).Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(colAccent)).Padding(0, 1).Render(s)
}
