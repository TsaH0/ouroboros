package tui

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

func (m *AppModel) nextViewID(prefix string) string {
	m.viewSeq++
	return fmt.Sprintf("%s-%d", prefix, m.viewSeq)
}

// panes returns every open pane.
func (m *AppModel) panes() []*workspace.Pane {
	if m.ws == nil || m.ws.Layout() == nil {
		return nil
	}
	return m.ws.Layout().Panes()
}

// focusedView returns the focused pane's view, or nil.
func (m *AppModel) focusedView() workspace.View {
	if m.ws == nil {
		return nil
	}
	if p := m.ws.FocusedPane(); p != nil {
		return p.View
	}
	return nil
}

func is[T any](v workspace.View) bool { _, ok := v.(T); return ok }

// findView returns the first pane whose view satisfies match.
func (m *AppModel) findView(match func(workspace.View) bool) *workspace.Pane {
	for _, p := range m.panes() {
		if match(p.View) {
			return p
		}
	}
	return nil
}

// openPane adds v next to the focused pane, where the terminal has room.
func (m *AppModel) openPane(v workspace.View) tea.Cmd {
	return m.ws.Open(v).View.Init()
}

// focusOrOpen focuses an existing view of a kind or opens a new pane.
func (m *AppModel) focusOrOpen(match func(workspace.View) bool, create func() workspace.View) (workspace.View, tea.Cmd) {
	if p := m.findView(match); p != nil {
		m.ws.FocusPane(p.ID)
		return p.View, nil
	}
	v := create()
	return v, m.openPane(v)
}

func (m *AppModel) newHistory() *HistoryModel {
	h := NewHistoryModel(m.store, m.scopeMgr, m.width, m.height)
	h.id = m.nextViewID("history")
	return h
}

func (m *AppModel) openHistoryPane() tea.Cmd { return m.openPane(m.newHistory()) }

func (m *AppModel) focusOrOpenHistory() tea.Cmd {
	_, cmd := m.focusOrOpen(is[*HistoryModel], func() workspace.View { return m.newHistory() })
	return cmd
}

func (m *AppModel) openScopePane() tea.Cmd {
	_, cmd := m.focusOrOpen(is[*scopeView], func() workspace.View {
		if m.scopeMgr == nil {
			m.scopeMgr = scope.NewManager(m.store)
			m.repeaterSvc = repeater.NewHTTPService(m.scopeMgr)
		}
		sm := NewScopeModel(m.scopeMgr, m.store, m.width, m.height)
		return &scopeView{ScopeModel: &sm, id: m.nextViewID("scope")}
	})
	m.refreshScopeViews()
	return cmd
}

func (m *AppModel) openReconPane() tea.Cmd {
	_, cmd := m.focusOrOpen(is[*reconView], func() workspace.View {
		rm := NewReconModel(m.reconMgr, m.scopeMgr, m.width, m.height)
		return &reconView{ReconModel: &rm, id: m.nextViewID("recon")}
	})
	return cmd
}

// openRepeaterFor opens a single-request Repeater, floating or as a pane.
func (m *AppModel) openRepeaterFor(flow *model.Flow, floating bool) tea.Cmd {
	rm := NewRepeaterModel(flow, m.width, m.height)
	rv := &repeaterView{RepeaterModel: &rm, id: m.nextViewID("repeater")}
	if floating {
		return m.openFloating(rv)
	}
	return m.openPane(rv)
}

// handleWorkspaceCommand performs an explicit Ctrl+w split. The new pane is a
// second History view.
func (m *AppModel) handleWorkspaceCommand(v workspace.CommandMsg) tea.Cmd {
	switch v.Action {
	case workspace.CommandSplitVertical:
		return m.ws.SplitVSplit(m.newHistory()).View.Init()
	case workspace.CommandSplitHorizontal:
		return m.ws.SplitHSplit(m.newHistory()).View.Init()
	}
	return nil
}

// closeView closes the view with the given ID: the floating overlay if it is
// that view, otherwise the workspace pane with that ID.
func (m *AppModel) closeView(id string) {
	switch {
	case id == "":
	case m.floating != nil && m.floating.ID() == id:
		m.closeFloating()
	case m.ws != nil:
		m.ws.ClosePane(id)
	}
}

// ensureAPane reopens History if closing views left the workspace empty, so
// the user is never left looking at a blank screen.
func (m *AppModel) ensureAPane() tea.Cmd {
	if m.ws != nil && m.ws.Layout() == nil {
		return m.openHistoryPane()
	}
	return nil
}

// ------------------------------------------------------- Floating window --

// floatingSize is the inner size of the floating window.
func (m *AppModel) floatingSize() (w, h int) {
	w, h = m.width*84/100, m.height*86/100
	if w < 40 {
		w = m.width - 4
	}
	if h < 10 {
		h = m.height - 4
	}
	return max(1, w), max(1, h)
}

func (m *AppModel) openFloating(v workspace.View) tea.Cmd {
	m.floating = v
	v.Focus()
	v.Resize(m.floatingSize())
	return v.Init()
}

func (m *AppModel) closeFloating() {
	if m.floating != nil {
		m.floating.Blur()
		m.floating = nil
	}
}

// ----------------------------------------------------------------- Scope --

// hostOnly strips the port: scope rules match host names.
func hostOnly(host string) string { return (&url.URL{Host: host}).Hostname() }

func literalHostRule(host string, action scope.Action, priority int) scope.Rule {
	return scope.Rule{
		Kind: scope.RuleKindHost, Pattern: host, MatchMode: scope.MatchModeLiteral,
		Action: action, Enabled: true, Priority: priority,
	}
}

// refreshScopeViews re-reads the active rules everywhere they are shown.
func (m *AppModel) refreshScopeViews() {
	for _, p := range m.panes() {
		switch v := p.View.(type) {
		case *scopeView:
			v.ScopeModel.reload()
		case *HistoryModel:
			v.RefreshScopeBadges()
		}
	}
}

// importSelectedFlowAsScope adds a session rule for the host of the flow
// selected in History and shows it in the Scope pane.
func (m *AppModel) importSelectedFlowAsScope() (bool, tea.Cmd) {
	p := m.findView(is[*HistoryModel])
	if p == nil || m.scopeMgr == nil {
		return false, nil
	}
	flow := p.View.(*HistoryModel).SelectedFlow()
	if flow == nil || flow.Host == "" {
		return false, nil
	}
	if _, err := m.scopeMgr.AddRuleInMemory(literalHostRule(hostOnly(flow.Host), scope.ActionInclude, 10)); err != nil {
		return true, toast("✗ Scope: %v", err)
	}
	return true, m.openScopePane()
}

// toggleHostScope flips the selected flow's host between included and
// excluded, for this session only.
func (m *AppModel) toggleHostScope(flow *model.Flow) tea.Cmd {
	if flow == nil || flow.Host == "" || m.scopeMgr == nil {
		return nil
	}
	host := hostOnly(flow.Host)
	action, done := scope.ActionInclude, "✓ Included %s in session scope"
	if m.scopeMgr.HostStatus(host) == model.ScopeInScope {
		action, done = scope.ActionExclude, "✗ Excluded %s from session scope"
	}
	// Drop this host's earlier rules first so toggling never leaves
	// conflicting duplicates.
	_, err := m.scopeMgr.RemoveHostRulesInMemory(host)
	if err == nil {
		_, err = m.scopeMgr.AddRuleInMemory(literalHostRule(host, action, 100))
	}
	m.refreshScopeViews()
	if err != nil {
		m.toast = "✗ Scope: " + err.Error()
		return nil
	}
	m.toast = fmt.Sprintf(done, host)
	return nil
}

// ------------------------------------------------------- Clearing history --

func (m *AppModel) clearAllHistoryScreens() {
	for _, p := range m.panes() {
		if h, ok := p.View.(*HistoryModel); ok {
			h.ClearScreen()
		}
	}
}

// wipeAllHistory deletes stored flows. The screens are only cleared once the
// data is really gone.
func (m *AppModel) wipeAllHistory() error {
	clearFlows := m.store.ClearFlows
	if m.eng != nil {
		clearFlows = m.eng.ClearHistory // also resets the site map and logger
	}
	err := clearFlows(context.Background())
	if err == nil || errors.Is(err, store.ErrNotCompacted) {
		m.clearAllHistoryScreens()
	}
	return err
}

func (m *AppModel) handleConfirmWipeKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch v.String() {
	case "y", "Y", "enter":
		m.confirmWipe = false
		if err := m.wipeAllHistory(); errors.Is(err, store.ErrNotCompacted) {
			return m, toast("⚠ %v", err)
		} else if err != nil {
			return m, toast("✗ History was not wiped: %v", err)
		}
		return m, toast("✓ History wiped")
	case "n", "N", "esc", "q":
		m.confirmWipe = false
	}
	return m, nil
}

// newPrompt returns a focused one-line input for a prompt overlay.
func newPrompt(placeholder string) textinput.Model {
	in := textinput.New()
	in.Prompt = ""
	in.Placeholder = placeholder
	in.Focus()
	return in
}
