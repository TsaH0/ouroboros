package tui

import (
	"fmt"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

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

func (m *AppModel) openTarget() (*targetView, tea.Cmd) {
	v, cmd := m.focusOrOpen(is[*targetView], func() workspace.View { return newTargetView(m.eng, m.nextViewID("target")) })
	return v.(*targetView), cmd
}

func (m *AppModel) openRepeaterTabs() (*repeaterTabsView, tea.Cmd) {
	v, cmd := m.focusOrOpen(is[*repeaterTabsView], func() workspace.View {
		if m.repeaterTabs == nil {
			m.repeaterTabs = newRepeaterTabsView(m.nextViewID("repeater-tabs"))
		}
		return m.repeaterTabs
	})
	return v.(*repeaterTabsView), cmd
}

func (m *AppModel) focusIssues() (*issuesView, tea.Cmd) {
	v, cmd := m.focusOrOpen(is[*issuesView], func() workspace.View { return newIssuesView(m.store, m.nextViewID("issues")) })
	return v.(*issuesView), cmd
}

func (m *AppModel) openReport() tea.Cmd {
	v, cmd := m.focusIssues()
	return tea.Batch(cmd, v.promptReport())
}

func (m *AppModel) openIssues() tea.Cmd {
	_, cmd := m.focusIssues()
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
		return m.openScopePane()
	}
	return nil
}

// focusedFlowSource returns the flow source of the floating window, or else
// of the focused pane.
func (m *AppModel) focusedFlowSource() flowSource {
	view := m.focusedView()
	if m.floating != nil {
		view = m.floating
	}
	switch v := view.(type) {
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
	f.Request = messageFromEdits(r.currentEdits())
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
		m, _ := f.Request.Decoded()
		data = m.WireBytes(true)
		name = "request " + name
	} else {
		if f.Response == nil {
			return toast("Flow has no response")
		}
		m, _ := f.Response.Decoded()
		data = m.WireBytes(false)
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
	dv.SetInput(msgPart.DecodedBody())
	return cmd
}

func (m *AppModel) sendToSequencer(f *model.Flow) tea.Cmd {
	sv, cmd := m.openSequencer()
	sv.SetSourceFromFlow(f)
	return cmd
}

func (m *AppModel) openFuzzer() (*fuzzerView, tea.Cmd) {
	v, cmd := m.focusOrOpen(is[*fuzzerView], func() workspace.View {
		if m.fuzz == nil {
			m.fuzz = newFuzzerView(m.eng, m.nextViewID("fuzzer"))
		}
		return m.fuzz
	})
	return v.(*fuzzerView), cmd
}

func (m *AppModel) sendToFuzzer(f *model.Flow) tea.Cmd {
	if rv, ok := m.focusedView().(*repeaterTabsView); ok && m.floating == nil && rv.tab() != nil {
		f = repeaterFlow(&rv.tab().m) // as edited, which may not have been sent yet
	}
	v, cmd := m.openFuzzer()
	if err := v.load(f); err != nil {
		return tea.Batch(cmd, toast("✗ %v", err))
	}
	return cmd
}

func (m *AppModel) openInspector(f *model.Flow) tea.Cmd {
	if f == nil {
		return toast("Nothing selected to inspect")
	}
	return m.openFloating(newInspectorView(f, m.nextViewID("inspector")))
}

// openWebSocketsFor shows the frames of a WebSocket flow.
func (m *AppModel) openWebSocketsFor(f *model.Flow) tea.Cmd {
	if f == nil || f.Protocol != model.ProtoWebSocket {
		return toast("Not a WebSocket flow (Ctrl+P websockets lists every connection)")
	}
	return m.openWebSockets(f.ID)
}

// openWebSockets shows the frames of one connection, or of all when connID is
// empty.
func (m *AppModel) openWebSockets(connID string) tea.Cmd {
	v, cmd := m.focusOrOpen(is[*websocketsView], func() workspace.View {
		v := newWebsocketsView(m.store, m.nextViewID("websockets"))
		if m.eng != nil {
			v.send = m.eng.Repeater.SendWebSocket
		}
		return v
	})
	return tea.Batch(cmd, v.(*websocketsView).show(connID))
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
			return tea.Batch(m.finishInterceptedFlow(v.flow.ID), toast("✓ Forwarded edited response"))
		}
		return nil
	}
	req, err := parseEditedRequest(v.data, v.flow)
	if err != nil {
		return toast("✗ %v", err)
	}
	if v.target == editTargetPausedRequest {
		return func() tea.Msg {
			return forwardEditedMsg{flow: v.flow, edits: repeater.Edits{Method: req.Method, URL: req.URL, Headers: req.Headers, Body: req.Body}}
		}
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

// handleEditorKey is Ctrl+E: edit the current request, or the paused message,
// in $EDITOR.
func (m *AppModel) handleEditorKey() tea.Cmd {
	src := m.focusedFlowSource()
	if src == nil {
		return toast("Nothing selected to edit")
	}
	f := src.SelectedFlow()
	if f == nil {
		return toast("Nothing selected to edit")
	}
	switch {
	case m.floating == nil && is[*repeaterTabsView](m.focusedView()):
		return m.editFlowInEditor(f, editTargetCurrentTab)
	case m.interceptModel != nil && m.interceptModel.IsResponse(f.ID) && f.Response != nil:
		return m.editPausedResponse(f)
	case m.proxy != nil && m.proxy.IsInterceptPending(f.ID):
		return m.editFlowInEditor(f, editTargetPausedRequest)
	}
	return m.editFlowInEditor(f, editTargetNewTab)
}

// editPausedResponse opens a paused response in $EDITOR, decompressed when
// possible. The proxy never pauses a response it captured only partly, so the
// body is complete.
func (m *AppModel) editPausedResponse(f *model.Flow) tea.Cmd {
	resp, complete := f.Response.Decoded()
	if !complete {
		resp = f.Response
	}
	return openInEditor(resp.WireBytes(false), editTargetResponse, f)
}
