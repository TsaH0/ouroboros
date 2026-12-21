package tui

import (
	"context"
	"errors"
	"regexp"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
)

// interceptController is the part of the proxy the UI drives: pausing,
// forwarding and dropping intercepted flows. *proxy.Proxy implements it; tests
// substitute a fake.
type interceptController interface {
	IsInterceptPending(id string) bool
	HandleInterceptCommand(msg.ForwardInterceptedFlow)
	HandleInterceptCommandDrop(msg.DropInterceptedFlow)
	SetInterceptService(intercept.Service)
}

// responseInterceptController is the optional part of the proxy that pauses
// responses. *proxy.Proxy implements it.
type responseInterceptController interface {
	IsResponseInterceptPending(id string) bool
	HandleResponseCommand(msg.ForwardInterceptedResponse)
	HandleResponseCommandDrop(msg.DropInterceptedResponse)
}

func (m *AppModel) setInterceptEnabled(on bool) {
	m.interceptEnabled = on
	if m.proxy == nil {
		return
	}
	var rules []intercept.Rule
	if on {
		rules = []intercept.Rule{{Allow: true, Host: regexp.MustCompile(".*")}}
	}
	m.proxy.SetInterceptService(intercept.NewMatcher(rules))
}

func (m *AppModel) toggleIntercept() tea.Cmd {
	m.setInterceptEnabled(!m.interceptEnabled)
	if m.interceptEnabled {
		return toast("● Intercept ON — matching requests will pause in 4 Intercept")
	}
	return toast("○ Intercept OFF")
}

func (m *AppModel) ensureInterceptModel() {
	if m.interceptModel == nil {
		m.interceptModel = NewInterceptModel(m.width, m.height)
	}
}

func (m *AppModel) openInterceptPane() tea.Cmd {
	m.ensureInterceptModel()
	if p := m.findView(is[*InterceptModel]); p != nil {
		m.ws.FocusPane(p.ID)
		return nil
	}
	return m.openPane(m.interceptModel)
}

// showInterceptQueue opens the queue the first time something is paused. An
// open queue is left alone so it does not steal the focus.
func (m *AppModel) showInterceptQueue() tea.Cmd {
	if m.ws == nil || m.findView(is[*InterceptModel]) != nil {
		return nil
	}
	return m.openPane(m.interceptModel)
}

// queuePausedRequest lists a request the proxy has just paused.
func (m *AppModel) queuePausedRequest(id string) tea.Cmd {
	flow, err := m.store.GetFlow(context.Background(), id)
	var warn tea.Cmd
	if err != nil || flow == nil {
		// The client is still waiting, so the flow must stay reachable.
		flow = &model.Flow{ID: id, Host: "(flow could not be loaded)", State: model.FlowIntercepted}
		warn = toast("✗ Paused flow %s could not be loaded; it can still be forwarded or dropped", shortFlowID(id))
	}
	m.ensureInterceptModel()
	m.interceptModel.AddFlow(flow)
	return tea.Batch(m.showInterceptQueue(), warn)
}

// release forwards or drops a queued flow, at whichever stage it is paused.
func (m *AppModel) release(flowID string, forward bool) {
	if m.interceptModel != nil && m.interceptModel.IsResponse(flowID) {
		rc, ok := m.proxy.(responseInterceptController)
		switch {
		case !ok:
		case forward:
			rc.HandleResponseCommand(msg.ForwardInterceptedResponse{FlowID: flowID})
		default:
			rc.HandleResponseCommandDrop(msg.DropInterceptedResponse{FlowID: flowID})
		}
		return
	}
	switch {
	case m.proxy == nil:
	case forward:
		m.proxy.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: flowID})
	default:
		m.proxy.HandleInterceptCommandDrop(msg.DropInterceptedFlow{FlowID: flowID})
	}
}

// forwardEdited releases a paused request with the user's changes. If the
// changes cannot be forwarded the flow stays paused and the reason is
// returned.
func (m *AppModel) forwardEdited(v forwardEditedMsg) error {
	if m.proxy == nil {
		return nil
	}
	if !m.proxy.IsInterceptPending(v.flow.ID) {
		return errors.New("it is no longer paused (timed out, or the client went away)")
	}
	paused := v.flow
	if m.interceptModel != nil {
		// v.flow may already carry edits; diff against what was captured.
		if f := m.interceptModel.Flow(v.flow.ID); f != nil {
			paused = f
		}
	}
	edited, err := interceptEdits(paused, v.edits, m.scopeMgr)
	if err != nil {
		return err
	}
	m.proxy.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: v.flow.ID, Edited: edited})
	return nil
}

// finishInterceptedFlow tidies the UI once a paused flow has been forwarded
// or dropped: it leaves the queue, and every detail view of it closes,
// floating or in a pane.
func (m *AppModel) finishInterceptedFlow(flowID string) tea.Cmd {
	if m.interceptModel != nil {
		m.interceptModel.RemoveFlow(flowID)
	}
	if m.ws == nil {
		return nil
	}
	showsFlow := func(v any) bool {
		dv, ok := v.(*detailView)
		return ok && dv.flow != nil && dv.flow.ID == flowID
	}
	if showsFlow(m.floating) {
		m.closeFloating()
	}
	for _, p := range m.panes() {
		if showsFlow(p.View) {
			m.ws.ClosePane(p.ID)
		}
	}
	return m.ensureAPane()
}

// handleInterceptKey handles the queue's keys while it is focused.
func (m *AppModel) handleInterceptKey(v tea.KeyPressMsg) (bool, tea.Cmd) {
	im, ok := m.focusedView().(*InterceptModel)
	if !ok || m.ws.WaitingForWindow() {
		return false, nil
	}
	k := v.String()
	switch k {
	case "C":
		for _, f := range im.Flows() {
			m.release(f.ID, false)
		}
		im.ClearAll()
		return true, nil
	case "q":
		m.ws.CloseFocused() // closes the pane, does not quit
		return true, m.ensureAPane()
	case "enter", "f", "d":
	default:
		return false, nil
	}

	flow := im.SelectedFlow()
	if flow == nil {
		return true, nil
	}
	if k != "enter" {
		m.release(flow.ID, k == "f")
		return true, m.finishInterceptedFlow(flow.ID)
	}
	if im.IsResponse(flow.ID) && flow.Response != nil {
		return true, m.editPausedResponse(flow)
	}
	detail := NewDetailModel(flow, m.width, m.height)
	return true, m.openFloating(&detailView{DetailModel: &detail, id: m.nextViewID("detail-float")})
}
