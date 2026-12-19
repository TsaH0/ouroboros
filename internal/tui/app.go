package tui

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/project"
	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/workspace"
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

// AppModel is the top-level Bubble Tea model for the Ouroboros TUI.
type AppModel struct {
	store                  store.Store
	proxy                  interceptController // nil when running without a proxy
	repeaterSvc            repeater.Service
	reconMgr               *recon.Engine
	reconProgressListening bool
	scopeMgr               *scope.Manager
	ws                     *workspace.Manager
	history                *HistoryModel
	help                   help.Model
	quitting               bool
	interceptEnabled       bool
	width                  int
	height                 int
	ready                  bool
	viewSeq                uint64
	commandMode            bool
	commandInput           textinput.Model
	projectStore           *project.Store
	activeProject          string
	// Project picker overlay (N: new, P: switch).
	projectPicker   bool
	projectList     []string
	projectCursor   int
	creatingProject bool
	newProjectInput textinput.Model
	// Confirm wipe (D: delete persisted history).
	confirmWipe bool
	// Intercept queue tab (3) and floating editor.
	interceptModel *InterceptModel
	floating       workspace.View
	// Burp/Caido top bar, help modal, and action feedback toast.
	proxyAddr string
	showHelp  bool
	toast     string
	// Engine-backed tools (nil in unit tests that build a bare AppModel).
	eng        *engine.Engine
	sendTo     *sendToMenu
	paletteIdx int
}

// SetProxyAddr records the proxy listen address for the top and status bars.
func (m *AppModel) SetProxyAddr(addr string) {
	m.proxyAddr = addr
	m.syncStatusBar()
}

// SetReconEngine sets the recon engine (called from main).
func (m *AppModel) SetReconEngine(engine *recon.Engine) {
	m.reconMgr = engine
}

func (m *AppModel) Init() tea.Cmd {
	if m.eng != nil {
		return toolTick()
	}
	return nil
}

func waitForReconProgress(ch <-chan recon.ProgressUpdate) tea.Cmd {
	return func() tea.Msg {
		select {
		case update, ok := <-ch:
			if !ok {
				return nil
			}
			return update
		}
	}
}

func (m *AppModel) Update(mgs tea.Msg) (tea.Model, tea.Cmd) {
	// Handle application-level messages first.
	switch v := mgs.(type) {
	case tea.PasteMsg:
		// Bracketed paste — route to focused input (scope, detail, repeater, command, new-project)
		if m.floating != nil {
			var cmd tea.Cmd
			m.floating, cmd = m.floating.Update(mgs)
			return m, cmd
		}
		if m.creatingProject {
			var cmd tea.Cmd
			m.newProjectInput, cmd = m.newProjectInput.Update(mgs)
			return m, cmd
		}
		if m.commandMode {
			var cmd tea.Cmd
			m.commandInput, cmd = m.commandInput.Update(mgs)
			return m, cmd
		}
		if m.ws != nil {
			cmd := m.ws.Update(mgs)
			return m, cmd
		}
		return m, nil
	case tea.WindowSizeMsg:
		m.width = v.Width
		m.height = v.Height
		m.ready = true
		m.help.SetWidth(v.Width)
		if m.ws != nil {
			m.ws.Update(tea.WindowSizeMsg{Width: v.Width, Height: max(6, v.Height-1)})
		}
		m.syncStatusBar()
		return m, nil
	case tea.KeyPressMsg:
		// Ctrl+c is the only unconditional quit key.
		if key.Matches(v, key.NewBinding(key.WithKeys("ctrl+c"))) {
			m.quitting = true
			return m, tea.Quit
		}

		// Clear transient toast on next keypress.
		m.toast = ""

		// Help cheat-sheet overlay takes priority.
		if m.showHelp {
			if key.Matches(v, key.NewBinding(key.WithKeys("?", "esc", "q"))) {
				m.showHelp = false
			}
			return m, nil
		}

		// Confirm wipe overlay takes priority.
		if m.confirmWipe {
			return m.handleConfirmWipeKey(v)
		}

		// Send-To menu.
		if m.sendTo != nil {
			return m.handleSendToKey(v)
		}

		// Floating editor (detail/repeater for intercept) takes priority over panes.
		if m.floating != nil {
			return m.handleFloatingKey(v)
		}

		// Project picker / new-project overlays take priority.
		if m.projectPicker {
			return m.handleProjectPickerKey(v)
		}
		if m.creatingProject {
			return m.handleNewProjectKey(v)
		}

		// Command mode: route all keys to the command input.
		if m.commandMode {
			return m.handleCommandKey(v)
		}

		// Enter command mode / palette with ':' or Ctrl+P (unless the
		// focused pane is editing).
		if key.Matches(v, key.NewBinding(key.WithKeys(":", "ctrl+p"))) {
			focused := m.ws.FocusedPane()
			if focused == nil || !focused.View.IsEditing() {
				m.commandMode = true
				m.paletteIdx = 0
				m.commandInput = textinput.New()
				m.commandInput.Prompt = ""
				m.commandInput.Focus()
				return m, textinput.Blink
			}
		}
		// Ctrl+S Send-To and Ctrl+E $EDITOR work everywhere but insert mode.
		if focused := m.ws.FocusedPane(); focused == nil || !focused.View.IsEditing() {
			switch v.String() {
			case "ctrl+s":
				return m, m.openSendTo()
			case "ctrl+e":
				return m, m.handleEditorKey()
			}
		}

		// Global view-opening shortcuts (0/4/5/i) work from any pane
		// unless the focused pane has a text input capturing keystrokes.
		if handled, cmd := m.handleGlobalKey(v); handled {
			return m, cmd
		}
		if handled, cmd := m.handleHistoryKey(v); handled {
			return m, cmd
		}
		if handled, cmd := m.handleInterceptKey(v); handled {
			return m, cmd
		}
		// Delegate all other keys to the workspace manager.
		if m.ws != nil {
			cmd := m.ws.Update(v)
			return m, cmd
		}
		return m, nil

	case toastMsg:
		m.toast = string(v)
		return m, nil

	case toolTickMsg:
		var cmds []tea.Cmd
		if m.ws != nil {
			cmds = append(cmds, m.ws.Update(v))
		}
		return m, tea.Batch(append(cmds, toolTick())...)

	case editorDoneMsg:
		return m, m.handleEditorDone(v)

	case msg.ResponseInterceptionRequired:
		if v.Flow == nil {
			return m, nil
		}
		m.ensureInterceptModel()
		m.interceptModel.AddResponse(v.Flow)
		if m.ws != nil && m.findView(is[*InterceptModel]) == nil {
			pane := m.ws.SplitHSplit(m.interceptModel)
			return m, pane.View.Init()
		}
		return m, nil

	case workspace.AllClosedMsg:
		m.quitting = true
		return m, tea.Quit

	case backToListMsg:
		if m.floating != nil {
			m.closeFloating()
			return m, nil
		}
		if m.ws != nil {
			m.ws.CloseFocused()
			if m.ws.Layout() == nil {
				m.quitting = true
				return m, tea.Quit
			}
		}
		return m, nil

	case workspace.CommandMsg:
		return m, m.handleWorkspaceCommand(v)

	case msg.FlowCompleted:
		// Dispatch to all panes (history, etc.).
		if m.ws != nil {
			return m, m.ws.Update(v)
		}
		return m, nil

	case msg.ScopePresetChangedMsg:
		// Broadcast preset change to all history panes so they re-filter.
		if m.ws != nil {
			return m, m.ws.Update(v)
		}
		return m, nil

	case msg.InterceptionRequired:
		flow, err := m.store.GetFlow(context.Background(), v.FlowID)
		if err != nil || flow == nil {
			return m, nil
		}
		// Queue into intercept tab instead of auto-piling panes.
		m.ensureInterceptModel()
		m.interceptModel.AddFlow(flow)
		// Ensure intercept pane exists (auto-open on first intercept).
		hasInterceptPane := false
		if m.ws != nil {
			for _, p := range m.ws.Layout().Panes() {
				if _, ok := p.View.(*InterceptModel); ok {
					hasInterceptPane = true
					break
				}
			}
			if !hasInterceptPane {
				// Open intercept queue as a new pane (non-intrusive).
				pane := m.ws.SplitHSplit(m.interceptModel)
				return m, pane.View.Init()
			}
		}
		// Also broadcast to intercept pane if already open.
		if m.ws != nil {
			return m, m.ws.Update(v)
		}
		return m, nil

	case msg.ForwardInterceptedFlow:
		if m.proxy != nil {
			m.proxy.HandleInterceptCommand(v)
		}
		return m, m.finishInterceptedFlow(v.FlowID)

	case msg.DropInterceptedFlow:
		if m.proxy != nil {
			m.proxy.HandleInterceptCommandDrop(v)
		}
		return m, m.finishInterceptedFlow(v.FlowID)

	case detailOpenRepeaterMsg:
		repeater := NewRepeaterModel(v.flow, m.width, m.height)
		rv := &repeaterView{RepeaterModel: &repeater, id: m.nextViewID("repeater")}
		if m.floating != nil {
			// Detail was floating (intercept queue) — replace with repeater floating
			return m, m.openFloating(rv)
		}
		pane := m.ws.SplitHSplit(rv)
		return m, pane.View.Init()

	case recon.ProgressUpdate:
		var cmds []tea.Cmd
		if m.ws != nil {
			cmds = append(cmds, m.ws.Update(v))
		}
		// waitForReconProgress delivers one update per call; re-arm it so the
		// next update is read too (otherwise the engine's buffer fills up).
		if m.reconMgr != nil {
			cmds = append(cmds, waitForReconProgress(m.reconMgr.ProgressChan()))
		}
		return m, tea.Batch(cmds...)

	case reconResultMsg:
		if m.eng != nil && v.summary != nil {
			m.eng.AddReconSummary(v.summary)
		}
		if m.ws != nil {
			return m, m.ws.Update(v)
		}
		return m, nil

	case reconRunMsg:
		if m.reconMgr == nil {
			return m, func() tea.Msg {
				return reconResultMsg{err: fmt.Errorf("recon engine is not configured")}
			}
		}
		run := func() tea.Msg {
			summary, err := m.reconMgr.Run(context.Background(), v.target)
			return reconResultMsg{summary: summary, err: err}
		}
		if !m.reconProgressListening {
			m.reconProgressListening = true
			return m, tea.Batch(run, waitForReconProgress(m.reconMgr.ProgressChan()))
		}
		return m, run

	case repeaterResultMsg:
		return m, m.deliverToRepeaters(v)

	case repeaterScopeBlockMsg:
		return m, m.deliverToRepeaters(v)

	case repeaterSendMsg:
		// If this flow is currently intercepted and paused, forward the edited
		// request through the intercept channel instead of a separate replay.
		if m.proxy != nil && m.proxy.IsInterceptPending(v.flow.ID) {
			m.proxy.HandleInterceptCommand(msg.ForwardInterceptedFlow{
				FlowID: v.flow.ID,
				Edited: &msg.EditedRequest{
					Method:  v.edits.Method,
					URL:     v.edits.URL,
					Headers: v.edits.Headers,
					Body:    v.edits.Body,
				},
			})
			// Close the repeater that sent it (floating or a pane, focused
			// or not), plus every other view of the now-released flow.
			m.closeView(v.origin)
			return m, m.finishInterceptedFlow(v.flow.ID)
		}
		if m.eng != nil {
			return m, m.runRepeaterSend(v)
		}
		replay := m.repeaterSvc.Replay
		if v.override {
			replay = m.repeaterSvc.ReplayOverride
		}
		return m, func() tea.Msg {
			start := time.Now()
			resp, err := replay(context.Background(), v.flow, v.edits)
			dur := time.Since(start)
			if errors.Is(err, repeater.ErrOutOfScope) {
				return repeaterScopeBlockMsg{origin: v.origin}
			}
			return repeaterResultMsg{resp: resp, err: err, duration: dur, origin: v.origin}
		}
	}

	// Delegate remaining messages to workspace manager.
	if m.ws != nil {
		cmd := m.ws.Update(mgs)
		return m, cmd
	}
	return m, nil
}

// deliverToRepeaters hands a replay result to the floating repeater (it is
// not a workspace pane, so a workspace broadcast would miss it) and to the
// panes. Each repeater view ignores results addressed to another one.
func (m *AppModel) deliverToRepeaters(result tea.Msg) tea.Cmd {
	var cmds []tea.Cmd
	if rv, ok := m.floating.(*repeaterView); ok {
		updated, cmd := rv.Update(result)
		m.floating = updated
		cmds = append(cmds, cmd)
	}
	if m.ws != nil {
		cmds = append(cmds, m.ws.Update(result))
	}
	return tea.Batch(cmds...)
}

func (m *AppModel) setInterceptEnabled(on bool) {
	m.interceptEnabled = on
	if m.proxy == nil {
		return
	}
	if on {
		m.proxy.SetInterceptService(intercept.NewMatcher([]intercept.Rule{
			{Allow: true, Host: regexp.MustCompile(".*")},
		}))
	} else {
		m.proxy.SetInterceptService(intercept.NewMatcher(nil))
	}
}

func (m *AppModel) ensureInterceptModel() {
	if m.interceptModel == nil {
		m.interceptModel = NewInterceptModel(m.store, m.width, m.height)
	}
}

func (m *AppModel) openInterceptPane() tea.Cmd {
	m.ensureInterceptModel()
	// Focus existing or create new.
	if m.ws != nil {
		for _, p := range m.ws.Layout().Panes() {
			if _, ok := p.View.(*InterceptModel); ok {
				m.ws.FocusPane(p.ID)
				return nil
			}
		}
		pane := m.ws.SplitHSplit(m.interceptModel)
		return pane.View.Init()
	}
	return nil
}

// finishInterceptedFlow tidies the UI once a paused flow has been forwarded
// or dropped: it leaves the intercept queue and every detail view of it
// closes, whether floating or in a pane, focused or not. An empty flowID
// (a bare forward from the floating editor) just closes the overlay.
func (m *AppModel) finishInterceptedFlow(flowID string) tea.Cmd {
	if m.interceptModel != nil && flowID != "" {
		m.interceptModel.RemoveFlow(flowID)
	}
	if m.floating != nil {
		if dv, ok := m.floating.(*detailView); ok && dv.flow != nil && dv.flow.ID == flowID {
			m.closeFloating()
		} else if flowID == "" {
			m.closeFloating()
		}
	}
	if m.ws == nil {
		return nil
	}
	var stale []string
	if m.ws.Layout() != nil && flowID != "" {
		for _, p := range m.ws.Layout().Panes() {
			if dv, ok := p.View.(*detailView); ok && dv.flow != nil && dv.flow.ID == flowID {
				stale = append(stale, p.ID)
			}
		}
	}
	for _, id := range stale {
		m.ws.ClosePane(id)
	}
	return m.ensureAPane()
}

// closeView closes the view with the given ID: the floating overlay if it is
// that view, otherwise the workspace pane with that ID.
func (m *AppModel) closeView(id string) {
	if id == "" {
		return
	}
	if m.floating != nil && m.floating.ID() == id {
		m.closeFloating()
		return
	}
	if m.ws != nil {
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

func (m *AppModel) openFloating(v workspace.View) tea.Cmd {
	m.floating = v
	if v != nil {
		v.Focus()
		// Ensure floating gets current size (centered overlay will compute itself, but view needs size).
		fw := int(float64(m.width) * 0.84)
		fh := int(float64(m.height) * 0.86)
		if fw < 40 {
			fw = m.width - 4
		}
		if fh < 10 {
			fh = m.height - 4
		}
		v.Resize(fw, fh)
		return v.Init()
	}
	return nil
}

func (m *AppModel) closeFloating() {
	if m.floating != nil {
		m.floating.Blur()
		m.floating = nil
	}
}

func (m *AppModel) handleFloatingKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.floating == nil {
		return m, nil
	}
	// A view in insert mode gets every key: 'q' is a letter to type and esc
	// returns it to normal mode. Closing the overlay here would discard the
	// user's edits.
	if m.floating.IsEditing() {
		updated, cmd := m.floating.Update(v)
		m.floating = updated
		return m, cmd
	}
	// esc/q closes floating without forwarding (flow stays paused until f/d).
	if key.Matches(v, key.NewBinding(key.WithKeys("esc", "q"))) {
		// If floating is an intercept detail, q should just close overlay, not drop.
		// User can still f/d inside detail. So esc/q closes overlay only.
		if _, ok := m.floating.(*detailView); ok {
			// Check if user was editing — let detail handle esc first
			updated, cmd := m.floating.Update(v)
			if cmd != nil {
				m.floating = updated
				return m, cmd
			}
			// If detail didn't consume, close floating
			m.closeFloating()
			return m, nil
		}
		m.closeFloating()
		return m, nil
	}
	updated, cmd := m.floating.Update(v)
	m.floating = updated
	// If the floating detail emitted a Forward/Drop message, it will be handled
	// as a tea.Msg in the next Update cycle. For direct cmd returns (like backToListMsg
	// from detail's q), we need to catch it: check if update produced a command that
	// sends backToListMsg — simplest is to let next Update handle, but we also
	// handle immediate close if floating requested back.
	if cmd != nil {
		// Peek: if the floating view wants to close (backToList), close overlay.
		// We can't peek into cmd, so let it flow; but also handle esc above.
		return m, cmd
	}
	return m, nil
}

func (m *AppModel) handleInterceptKey(v tea.KeyPressMsg) (bool, tea.Cmd) {
	if m.ws == nil {
		return false, nil
	}
	focused := m.ws.FocusedPane()
	if focused == nil {
		return false, nil
	}
	im, ok := focused.View.(*InterceptModel)
	if !ok {
		return false, nil
	}
	if m.ws.WaitingForWindow() {
		return false, nil
	}
	switch {
	case key.Matches(v, key.NewBinding(key.WithKeys("enter"))):
		flow := im.SelectedFlow()
		if flow == nil {
			return true, nil
		}
		if im.IsResponse(flow.ID) && flow.Response != nil {
			return true, openInEditor(flow.Response.WireBytes(false), editTargetResponse, flow)
		}
		// Open floating editable detail for the selected intercepted flow.
		detail := NewDetailModel(flow, m.width, m.height)
		return true, m.openFloating(&detailView{DetailModel: &detail, id: m.nextViewID("detail-float")})
	case key.Matches(v, key.NewBinding(key.WithKeys("f"))):
		flow := im.SelectedFlow()
		if flow == nil {
			return true, nil
		}
		// Forward directly from queue without opening editor.
		if im.IsResponse(flow.ID) {
			if rc, ok := m.proxy.(responseInterceptController); ok {
				rc.HandleResponseCommand(msg.ForwardInterceptedResponse{FlowID: flow.ID})
			}
		} else if m.proxy != nil {
			m.proxy.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: flow.ID})
		}
		return true, m.finishInterceptedFlow(flow.ID)
	case key.Matches(v, key.NewBinding(key.WithKeys("d"))):
		flow := im.SelectedFlow()
		if flow == nil {
			return true, nil
		}
		if im.IsResponse(flow.ID) {
			if rc, ok := m.proxy.(responseInterceptController); ok {
				rc.HandleResponseCommandDrop(msg.DropInterceptedResponse{FlowID: flow.ID})
			}
		} else if m.proxy != nil {
			m.proxy.HandleInterceptCommandDrop(msg.DropInterceptedFlow{FlowID: flow.ID})
		}
		return true, m.finishInterceptedFlow(flow.ID)
	case key.Matches(v, key.NewBinding(key.WithKeys("C"))):
		// Clear all: drop all pending.
		for _, f := range im.flows {
			if im.IsResponse(f.ID) {
				if rc, ok := m.proxy.(responseInterceptController); ok {
					rc.HandleResponseCommandDrop(msg.DropInterceptedResponse{FlowID: f.ID})
				}
			} else if m.proxy != nil {
				m.proxy.HandleInterceptCommandDrop(msg.DropInterceptedFlow{FlowID: f.ID})
			}
		}
		im.ClearAll()
		return true, nil
	case key.Matches(v, key.NewBinding(key.WithKeys("q"))):
		// q in intercept tab closes pane (not quit).
		m.ws.CloseFocused()
		return true, nil
	}
	return false, nil
}

func (m *AppModel) renderFloatingOverlay(base string) string {
	if m.floating == nil {
		return base
	}
	fw := int(float64(m.width) * 0.84)
	fh := int(float64(m.height) * 0.86)
	if fw < 40 {
		fw = m.width - 4
	}
	if fh < 10 {
		fh = m.height - 4
	}
	// Render floating content sized to fw/fh with a border and shadow.
	content := m.floating.View()
	// Clamp floating content to fw/fh
	box := lipgloss.NewStyle().
		Width(fw).
		Height(fh).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color(colAccent)).
		Background(lipgloss.Color("236")).
		Padding(1, 2).
		Render(content)
	// Center over base using Place
	overlay := lipgloss.Place(m.width, m.height-2, lipgloss.Center, lipgloss.Center, box)
	// Dim background by overlaying — simple: just place foreground over background lines.
	// We overlay by stacking: background + overlay with transparency via Place's whitespace.
	// For terminal, we just return overlay centered; the base is underneath but Place already handles.
	// Combine: place overlay on top of base content area.
	bLines := strings.Split(base, "\n")
	oLines := strings.Split(overlay, "\n")
	// Overlay oLines onto bLines where oLines is not just spaces.
	maxH := max(len(bLines), len(oLines))
	var out []string
	for i := 0; i < maxH; i++ {
		var bl, ol string
		if i < len(bLines) {
			bl = bLines[i]
		}
		if i < len(oLines) {
			ol = oLines[i]
		}
		if strings.TrimSpace(ol) == "" {
			out = append(out, bl)
		} else {
			out = append(out, ol)
		}
	}
	return strings.Join(out, "\n")
}

// handleGlobalKey processes view-opening shortcuts (0/3/4/5) that work from
// any pane unless the focused pane is actively capturing text input.
func (m *AppModel) handleGlobalKey(v tea.KeyPressMsg) (bool, tea.Cmd) {
	if m.ws == nil {
		return false, nil
	}
	focused := m.ws.FocusedPane()
	if focused == nil {
		return false, nil
	}
	// Suppress global shortcuts while a pane has a text input active.
	if focused.View.IsEditing() {
		return false, nil
	}
	k := v.String()
	// Tool views claim the letters they use (Decoder's "i", Repeater's "t").
	if owner, ok := focused.View.(keyOwner); ok && owner.OwnsKey(k) && !(len(k) == 1 && (k[0] >= '0' && k[0] <= '9' || k == "?")) {
		return false, nil
	}
	switch k {
	case "0":
		// Legacy alias for 2 Proxy history: always opens a new History pane.
		return true, m.openHistoryPane()
	case "1", "2", "3", "4", "5", "6", "7", "8", "9":
		return true, m.openWorkspace(k)
	case "i":
		return m.importSelectedFlowAsScope()
	case "N":
		// N: new project — prompt for name and save current scope rules.
		m.ensureProjectStore()
		m.creatingProject = true
		m.newProjectInput = textinput.New()
		m.newProjectInput.Prompt = ""
		m.newProjectInput.Placeholder = "project name"
		m.newProjectInput.Focus()
		return true, textinput.Blink
	case "P":
		// P: project switcher picker.
		m.ensureProjectStore()
		m.openProjectPicker()
		return true, nil
	case "T":
		// T: toggle intercept (pause matching flows for forward/drop/edit).
		return true, m.toggleIntercept()
	case "I":
		// I: Inspector for the selected flow.
		if src := m.focusedFlowSource(); src != nil {
			return true, m.openInspector(src.SelectedFlow())
		}
		return true, toast("Nothing selected to inspect")
	case "z":
		m.ws.ToggleZoom()
		return true, nil
	case "?":
		m.showHelp = true
		return true, nil
	}
	return false, nil
}

// importSelectedFlowAsScope finds a history pane, gets its selected flow,
// adds a scope rule for that flow's host, and focuses the scope pane.
func (m *AppModel) importSelectedFlowAsScope() (bool, tea.Cmd) {
	if m.ws == nil || m.scopeMgr == nil {
		return false, nil
	}
	// Find a history pane in the workspace.
	var history *HistoryModel
	for _, p := range m.ws.Layout().Panes() {
		if h, ok := p.View.(*HistoryModel); ok {
			history = h
			break
		}
	}
	if history == nil {
		return false, nil
	}
	flow := history.SelectedFlow()
	if flow == nil || flow.Host == "" {
		return false, nil
	}
	// Strip port from host — scope rules match hostname only.
	host := flow.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	_, err := m.scopeMgr.AddRuleInMemory(scope.Rule{
		Kind:      scope.RuleKindHost,
		Pattern:   host,
		MatchMode: scope.MatchModeLiteral,
		Action:    scope.ActionInclude,
		Enabled:   true,
		Priority:  10,
	})
	if err != nil {
		return false, nil
	}
	// Focus existing scope pane, or open new one if none exists.
	return true, m.focusOrOpenScopePane()
}

// focusOrOpenScopePane focuses an existing scope pane or opens a new one.
func (m *AppModel) focusOrOpenScopePane() tea.Cmd {
	for _, p := range m.ws.Layout().Panes() {
		if _, ok := p.View.(*scopeView); ok {
			m.ws.FocusPane(p.ID)
			return nil
		}
	}
	return m.openScopePane()
}

func (m *AppModel) openHistoryPane() tea.Cmd {
	history := NewHistoryModel(m.store, m.scopeMgr, m.width, m.height)
	history.id = m.nextViewID("history")
	pane := m.ws.SplitHSplit(history)
	return pane.View.Init()
}

// handleCommandKey routes keystrokes to the command bar input.
func (m *AppModel) handleCommandKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(v, key.NewBinding(key.WithKeys("esc"))):
		m.commandMode = false
		m.commandInput.Blur()
		return m, nil

	case key.Matches(v, key.NewBinding(key.WithKeys("enter"))):
		cmd := m.commandInput.Value()
		m.commandMode = false
		m.commandInput.Blur()
		return m.executeCommand(cmd)

	case key.Matches(v, key.NewBinding(key.WithKeys("down", "ctrl+n"))):
		m.paletteIdx = clampCursor(m.paletteIdx+1, len(m.paletteMatches(m.commandInput.Value())))
		return m, nil
	case key.Matches(v, key.NewBinding(key.WithKeys("up", "ctrl+p"))):
		m.paletteIdx = clampCursor(m.paletteIdx-1, len(m.paletteMatches(m.commandInput.Value())))
		return m, nil

	default:
		var cmd tea.Cmd
		m.commandInput, cmd = m.commandInput.Update(v)
		m.paletteIdx = 0
		return m, cmd
	}
}

// executeCommand parses and runs a vim-style command.
// Supported:
//
//	:w <name>   — save current scope rules as project <name>
//	:e <name>   — load project <name> into the scope manager
//	:ls         — list saved projects
//	:q          — quit
func (m *AppModel) executeCommand(input string) (tea.Model, tea.Cmd) {
	input = strings.TrimSpace(input)
	if input == "" {
		// Palette with nothing typed: run the highlighted entry.
		ms := m.paletteMatches("")
		if c := ms[clampCursor(m.paletteIdx, len(ms))]; c.run != nil {
			return m, c.run(m)
		}
		return m, nil
	}

	parts := strings.Fields(input)
	cmd := parts[0]

	switch cmd {
	case "w":
		name := ""
		if len(parts) > 1 {
			name = parts[1]
		}
		if name == "" {
			name = m.activeProject
		}
		if name == "" {
			name = "default"
		}
		if m.projectStore == nil {
			ps, err := project.NewStore("")
			if err != nil {
				return m, nil
			}
			m.projectStore = ps
		}
		rules := m.scopeMgr.Rules()
		if err := m.projectStore.Save(name, rules); err != nil {
			return m, nil
		}
		m.activeProject = name
		m.toast = "✓ Saved project " + name
		return m, nil

	case "e":
		if len(parts) < 2 {
			return m, nil
		}
		name := parts[1]
		if m.projectStore == nil {
			ps, err := project.NewStore("")
			if err != nil {
				return m, nil
			}
			m.projectStore = ps
		}
		rules, err := m.projectStore.Load(name)
		if err != nil {
			return m, nil
		}
		m.scopeMgr.ReplaceRules(rules)
		m.activeProject = name
		// Refresh any open scope panes.
		for _, p := range m.ws.Layout().Panes() {
			if sv, ok := p.View.(*scopeView); ok {
				sv.ScopeModel.rules = m.scopeMgr.Rules()
				sv.ScopeModel.refreshTable()
			}
		}
		return m, nil

	case "ls":
		if m.projectStore == nil {
			ps, err := project.NewStore("")
			if err != nil {
				return m, nil
			}
			m.projectStore = ps
		}
		names, err := m.projectStore.List()
		if err != nil || len(names) == 0 {
			m.toast = "No saved projects yet (use :w <name>)"
			return m, nil
		}
		m.toast = "Projects: " + strings.Join(names, ", ")
		return m, nil

	case "clear":
		// :clear — clear screen only (DB kept, restart restores).
		m.clearAllHistoryScreens()
		return m, nil
	case "clear!", "wipe", "purge":
		// :clear! / :wipe / :purge — delete persisted flows (DB + screen).
		m.confirmWipe = true
		return m, nil

	case "q":
		m.quitting = true
		return m, tea.Quit
	}

	// Not a legacy command: run the highlighted palette entry.
	if ms := m.paletteMatches(input); len(ms) > 0 {
		if c := ms[clampCursor(m.paletteIdx, len(ms))]; c.run != nil {
			return m, c.run(m)
		}
	}
	m.toast = "Unknown command: " + parts[0]
	return m, nil
}

// handleHistoryKey handles application-level shortcuts that are only valid
// while the history pane is focused.
func (m *AppModel) handleHistoryKey(v tea.KeyPressMsg) (bool, tea.Cmd) {
	if m.ws == nil {
		return false, nil
	}
	focused := m.ws.FocusedPane()
	if focused == nil {
		return false, nil
	}
	if _, ok := focused.View.(*HistoryModel); !ok {
		return false, nil
	}
	// Skip history-specific keys when a Ctrl+w prefix or search/preset input is active.
	if m.ws.WaitingForWindow() || focused.View.IsEditing() {
		return false, nil
	}

	switch {
	case key.Matches(v, key.NewBinding(key.WithKeys("q"))):
		m.quitting = true
		return true, tea.Quit
	case key.Matches(v, key.NewBinding(key.WithKeys("enter"))):
		// Floating detail (centered modal) instead of split — avoids pane pile-up
		return m.openSelectedFlow(func(flow *model.Flow) tea.Cmd {
			detail := NewDetailModel(flow, m.width, m.height)
			return m.openFloating(&detailView{
				DetailModel: &detail,
				id:          m.nextViewID("detail"),
			})
		})
	case key.Matches(v, key.NewBinding(key.WithKeys("r"))):
		return m.openSelectedFlow(func(flow *model.Flow) tea.Cmd {
			repeater := NewRepeaterModel(flow, m.width, m.height)
			return m.openFloating(&repeaterView{
				RepeaterModel: &repeater,
				id:            m.nextViewID("repeater"),
			})
		})
	case key.Matches(v, key.NewBinding(key.WithKeys("s"))):
		// Toggle the selected flow's host scope from history.
		focused := m.ws.FocusedPane()
		history, ok := focused.View.(*HistoryModel)
		if !ok {
			return false, nil
		}
		flow := history.SelectedFlow()
		if flow == nil || flow.Host == "" {
			return true, nil
		}
		// Strip port from host — scope rules match hostname only.
		host := flow.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		// Check current status BEFORE removing old rules.
		status := m.scopeMgr.HostStatus(host)
		// Remove any existing literal host rules for this host
		// so the toggle is clean (no conflicting duplicates).
		// Use in-memory methods so rules don't persist to the DB.
		m.scopeMgr.RemoveHostRulesInMemory(host)

		if status == model.ScopeInScope {
			// Was in scope → add explicit exclude (session only).
			_, _ = m.scopeMgr.AddRuleInMemory(scope.Rule{
				Kind: scope.RuleKindHost, Pattern: host,
				MatchMode: scope.MatchModeLiteral, Action: scope.ActionExclude,
				Enabled: true, Priority: 100,
			})
		} else {
			// Was out of scope or unknown → add explicit include (session only).
			_, _ = m.scopeMgr.AddRuleInMemory(scope.Rule{
				Kind: scope.RuleKindHost, Pattern: host,
				MatchMode: scope.MatchModeLiteral, Action: scope.ActionInclude,
				Enabled: true, Priority: 100,
			})
		}
		history.RefreshScopeBadges(m.scopeMgr)
		if status == model.ScopeInScope {
			m.toast = "✗ Excluded " + host + " from session scope"
		} else {
			m.toast = "✓ Included " + host + " in session scope"
		}
		return true, nil
	case key.Matches(v, key.NewBinding(key.WithKeys("y"))):
		focused := m.ws.FocusedPane()
		if history, ok := focused.View.(*HistoryModel); ok {
			if flow := history.SelectedFlow(); flow != nil {
				if curl := buildCurlFromFlow(flow); curl != "" {
					if err := copyToClipboard(curl); err != nil {
						m.toast = "Clipboard unavailable in this terminal"
					} else {
						m.toast = "✓ Copied cURL for " + flow.Host
					}
				}
			}
		}
		return true, nil
	case key.Matches(v, key.NewBinding(key.WithKeys("f"))):
		// Toggle scope filter: show all flows vs only in-scope.
		focused := m.ws.FocusedPane()
		if history, ok := focused.View.(*HistoryModel); ok {
			history.scopeFilter = !history.scopeFilter
			history.applyFilter()
		}
		return true, nil

	case key.Matches(v, key.NewBinding(key.WithKeys("p"))):
		// Open preset picker overlay in the focused history pane.
		focused := m.ws.FocusedPane()
		if history, ok := focused.View.(*HistoryModel); ok {
			history.OpenPresetPicker()
		}
		return true, nil

	case key.Matches(v, key.NewBinding(key.WithKeys("C"))):
		// C: clear screen (display only, DB kept).
		m.clearAllHistoryScreens()
		return true, nil

	case key.Matches(v, key.NewBinding(key.WithKeys("D"))):
		// D: wipe persisted history (DB + screen) with confirm.
		m.confirmWipe = true
		return true, nil

	}
	return false, nil
}

func (m *AppModel) openSelectedFlow(open func(*model.Flow) tea.Cmd) (bool, tea.Cmd) {
	focused := m.ws.FocusedPane()
	history, ok := focused.View.(*HistoryModel)
	if !ok {
		return false, nil
	}
	flow := history.SelectedFlow()
	if flow == nil {
		return true, nil
	}
	return true, open(flow)
}

func (m *AppModel) openScopePane() tea.Cmd {
	if m.ws != nil && m.ws.Layout() != nil {
		for _, p := range m.ws.Layout().Panes() {
			if _, ok := p.View.(*scopeView); ok {
				m.ws.FocusPane(p.ID)
				return nil
			}
		}
	}
	scopeMgr := m.scopeMgr
	if scopeMgr == nil {
		scopeMgr = scope.NewManager(m.store)
		m.scopeMgr = scopeMgr
		m.repeaterSvc = repeater.NewHTTPService(scopeMgr)
	}
	scopeModel := NewScopeModel(scopeMgr, m.store, m.width, m.height)
	pane := m.ws.SplitHSplit(&scopeView{
		ScopeModel: &scopeModel,
		id:         m.nextViewID("scope"),
	})
	return pane.View.Init()
}

func (m *AppModel) openReconPane() tea.Cmd {
	if m.ws != nil && m.ws.Layout() != nil {
		for _, p := range m.ws.Layout().Panes() {
			if _, ok := p.View.(*reconView); ok {
				m.ws.FocusPane(p.ID)
				return nil
			}
		}
	}
	reconModel := NewReconModel(m.reconMgr, m.scopeMgr, m.width, m.height)
	pane := m.ws.SplitHSplit(&reconView{
		ReconModel: &reconModel,
		id:         m.nextViewID("recon"),
	})
	return pane.View.Init()
}

func (m *AppModel) handleWorkspaceCommand(v workspace.CommandMsg) tea.Cmd {
	// A split command creates a second history pane. This gives the generic
	// workspace manager a concrete view without duplicating mutable model
	// state, while number-key shortcuts open the functional workspaces.
	history := NewHistoryModel(m.store, m.scopeMgr, m.width, m.height)
	history.id = m.nextViewID("history")
	var pane *workspace.Pane
	switch v.Action {
	case workspace.CommandSplitVertical:
		pane = m.ws.SplitVSplit(history)
	case workspace.CommandSplitHorizontal:
		pane = m.ws.SplitHSplit(history)
	default:
		return nil
	}
	return pane.View.Init()
}

func (m *AppModel) nextViewID(prefix string) string {
	m.viewSeq++
	return fmt.Sprintf("%s-%d", prefix, m.viewSeq)
}

// filterReconInScope returns a copy of the summary containing only in-scope hosts and endpoints.
func filterReconInScope(s *recon.ReconSummary, sc *scope.Manager) *recon.ReconSummary {
	if s == nil || sc == nil {
		return s
	}
	filtered := *s
	filtered.Hosts = make([]recon.Host, 0, len(s.Hosts))
	for _, h := range s.Hosts {
		u := &url.URL{Scheme: "https", Host: h.Hostname}
		if sc.Status(u) == model.ScopeInScope {
			filtered.Hosts = append(filtered.Hosts, h)
		}
	}
	filtered.Endpoints = make([]recon.Endpoint, 0, len(s.Endpoints))
	for _, e := range s.Endpoints {
		u, err := url.Parse(e.URL)
		if err == nil && sc.Status(u) == model.ScopeInScope {
			filtered.Endpoints = append(filtered.Endpoints, e)
		}
	}
	return &filtered
}

func (m *AppModel) ensureProjectStore() {
	if m.projectStore == nil {
		ps, _ := project.NewStore("")
		m.projectStore = ps
	}
}

func (m *AppModel) openProjectPicker() {
	if m.projectStore == nil {
		return
	}
	names, _ := m.projectStore.List()
	m.projectList = names
	m.projectCursor = 0
	// Pre-select active project.
	for i, n := range names {
		if n == m.activeProject {
			m.projectCursor = i
			break
		}
	}
	m.projectPicker = true
}

func (m *AppModel) handleProjectPickerKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch v.String() {
	case "esc", "q", "P":
		m.projectPicker = false
		return m, nil
	case "j", "down":
		if m.projectCursor < len(m.projectList)-1 {
			m.projectCursor++
		}
		return m, nil
	case "k", "up":
		if m.projectCursor > 0 {
			m.projectCursor--
		}
		return m, nil
	case "enter", " ":
		if len(m.projectList) == 0 {
			m.projectPicker = false
			return m, nil
		}
		name := m.projectList[m.projectCursor]
		m.projectPicker = false
		rules, err := m.projectStore.Load(name)
		if err != nil {
			return m, nil
		}
		m.scopeMgr.ReplaceRules(rules)
		m.activeProject = name
		for _, p := range m.ws.Layout().Panes() {
			if sv, ok := p.View.(*scopeView); ok {
				sv.ScopeModel.rules = m.scopeMgr.Rules()
				sv.ScopeModel.refreshTable()
			}
		}
		// Re-evaluate scope badges in any history pane.
		for _, p := range m.ws.Layout().Panes() {
			if h, ok := p.View.(*HistoryModel); ok {
				h.RefreshScopeBadges(m.scopeMgr)
			}
		}
		return m, nil
	case "n", "N":
		// Quick-create from picker.
		m.projectPicker = false
		m.creatingProject = true
		m.newProjectInput = textinput.New()
		m.newProjectInput.Prompt = ""
		m.newProjectInput.Placeholder = "new project name"
		m.newProjectInput.Focus()
		return m, textinput.Blink
	}
	return m, nil
}

func (m *AppModel) handleNewProjectKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(v, key.NewBinding(key.WithKeys("esc"))):
		m.creatingProject = false
		m.newProjectInput.Blur()
		return m, nil
	case key.Matches(v, key.NewBinding(key.WithKeys("enter"))):
		name := strings.TrimSpace(m.newProjectInput.Value())
		m.creatingProject = false
		m.newProjectInput.Blur()
		if name == "" {
			return m, nil
		}
		m.ensureProjectStore()
		rules := m.scopeMgr.Rules()
		_ = m.projectStore.Save(name, rules)
		m.activeProject = name
		// New project = clean slate: clear history display (screen only, DB kept).
		m.clearAllHistoryScreens()
		return m, nil
	default:
		var cmd tea.Cmd
		m.newProjectInput, cmd = m.newProjectInput.Update(v)
		return m, cmd
	}
}

func (m *AppModel) clearAllHistoryScreens() {
	if m.ws == nil {
		return
	}
	for _, p := range m.ws.Layout().Panes() {
		if h, ok := p.View.(*HistoryModel); ok {
			h.ClearScreen()
		}
	}
}

func (m *AppModel) wipeAllHistory() {
	if m.store != nil {
		_ = m.store.ClearFlows(context.Background())
	}
	m.clearAllHistoryScreens()
}

func (m *AppModel) handleConfirmWipeKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch v.String() {
	case "y", "Y", "enter":
		m.confirmWipe = false
		m.wipeAllHistory()
		return m, nil
	case "n", "N", "esc", "q":
		m.confirmWipe = false
		return m, nil
	}
	return m, nil
}

func (m AppModel) renderConfirmWipe() string {
	var b strings.Builder
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colRed)).Render("  ⚠  Wipe all HTTP history?")
	b.WriteString("\n" + title + "\n\n")
	b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("  This deletes ALL flows + analyses from SQLite (persistent)."))
	b.WriteString("\n")
	b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("  Use C (clear) for screen-only instead."))
	b.WriteString("\n\n")
	b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Render("  y: confirm wipe   n/esc: cancel"))
	return b.String()
}

func (m AppModel) View() tea.View {
	if !m.ready {
		return tea.View{Content: "Loading...", AltScreen: true}
	}

	var statusBar string
	parts := []string{}
	if m.activeProject != "" {
		parts = append(parts, fmt.Sprintf("project: %s", m.activeProject))
	}
	if m.interceptEnabled {
		parts = append(parts, lipgloss.NewStyle().Foreground(lipgloss.Color(colRed)).Bold(true).Render("● INTERCEPT ON"))
	} else {
		parts = append(parts, lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("intercept: off (T)"))
	}
	if len(parts) > 0 {
		statusBar = " " + strings.Join(parts, " | ")
	}

	// Help overlay.
	if m.showHelp {
		return tea.View{Content: m.renderHelpOverlay(), AltScreen: true}
	}

	// Wipe confirm takes highest priority.
	if m.confirmWipe {
		return tea.View{Content: m.renderConfirmWipe(), AltScreen: true}
	}

	// Project picker / new-project overlays render full-screen.
	if m.projectPicker {
		return tea.View{Content: m.renderProjectPicker(), AltScreen: true}
	}
	if m.creatingProject {
		return tea.View{Content: m.renderNewProjectPrompt(), AltScreen: true}
	}

	if m.ws != nil {
		m.syncStatusBar()
		content := m.ws.View()
		if m.toast != "" {
			lines := strings.Split(content, "\n")
			if len(lines) > 0 {
				toastLine := lipgloss.NewStyle().
					Width(m.width).
					Background(lipgloss.Color("236")).
					Foreground(lipgloss.Color(colGreen)).
					Bold(true).
					Render(" " + m.toast)
				lines[len(lines)-1] = toastLine
				content = strings.Join(lines, "\n")
			}
		}
		if m.commandMode {
			content = m.overlayBox(content, modalBox(stTitle.Render("Command palette")+stMuted.Render("  type to filter · ↑/↓ · enter · esc")+"\n"+m.renderPalette(), min(max(40, m.width-8), 100)))
			lines := strings.Split(content, "\n")
			if len(lines) > 0 {
				lines = lines[:len(lines)-1]
			}
			cmdBar := lipgloss.NewStyle().
				Width(m.width).
				Background(lipgloss.Color("236")).
				Foreground(lipgloss.Color("255")).
				Render(":" + m.commandInput.View())
			lines = append(lines, cmdBar)
			content = strings.Join(lines, "\n")
		} else if statusBar != "" {
			lines := strings.Split(content, "\n")
			if len(lines) > 0 {
				last := lines[len(lines)-1]
				if strings.Contains(last, "proxy:") {
					lines[len(lines)-1] = statusBar + " |" + last
				}
			}
			content = strings.Join(lines, "\n")
		}
		// Floating intercept editor overlays everything (centered modal).
		if m.floating != nil {
			// Render floating as centered bordered box over dimmed base.
			fw := int(float64(m.width) * 0.84)
			fh := int(float64(m.height) * 0.86)
			if fw < 40 {
				fw = m.width - 4
			}
			if fh < 10 {
				fh = m.height - 4
			}
			floatingContent := m.floating.View()
			box := lipgloss.NewStyle().
				Width(fw).
				Height(fh).
				Border(lipgloss.RoundedBorder()).
				BorderForeground(lipgloss.Color(colAccent)).
				Render(floatingContent)
			overlay := lipgloss.Place(m.width, m.height-2, lipgloss.Center, lipgloss.Center, box)
			// Merge base content area (above help/status) with overlay.
			parts := strings.Split(content, "\n")
			helpAndStatus := ""
			if len(parts) >= 2 {
				helpAndStatus = "\n" + parts[len(parts)-2] + "\n" + parts[len(parts)-1]
				parts = parts[:len(parts)-2]
			}
			baseArea := strings.Join(parts, "\n")
			oLines := strings.Split(overlay, "\n")
			bLines := strings.Split(baseArea, "\n")
			maxH := max(len(bLines), len(oLines))
			var merged []string
			for i := 0; i < maxH; i++ {
				var bl, ol string
				if i < len(bLines) {
					bl = bLines[i]
				}
				if i < len(oLines) {
					ol = oLines[i]
				}
				if strings.TrimSpace(ol) == "" {
					merged = append(merged, bl)
				} else {
					merged = append(merged, ol)
				}
			}
			content = strings.Join(merged, "\n") + helpAndStatus
		}
		if m.sendTo != nil {
			content = m.overlayBox(content, modalBox(m.renderSendTo(), 62))
		}
		content = m.renderTopBar() + "\n" + content
		return tea.View{Content: content, AltScreen: true}
	}

	// Fallback: show history if no workspace.
	if m.history != nil {
		return tea.View{Content: m.history.View(), AltScreen: true}
	}

	// Fallback splash with logo (no workspace/history)
	splash := renderLogoBanner(max(40, m.width)) + "\n\n" +
		lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Align(lipgloss.Center).Width(max(40, m.width)).Render("proxy: "+fmt.Sprintf("%d flows", 0))
	return tea.View{Content: splash, AltScreen: true}
}

func (m AppModel) renderProjectPicker() string {
	var b strings.Builder
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("  Projects  ")
	sub := lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render(fmt.Sprintf("(%d saved)", len(m.projectList)))
	b.WriteString("\n" + title + sub + "\n\n")
	if len(m.projectList) == 0 {
		b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("  No projects yet. Press n to create one."))
		b.WriteString("\n")
	} else {
		for i, name := range m.projectList {
			cursor := "  "
			if i == m.projectCursor {
				cursor = lipgloss.NewStyle().Foreground(lipgloss.Color(colAccent)).Render("▶ ")
			}
			mark := ""
			if name == m.activeProject {
				mark = lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen)).Render("  ● active")
			}
			style := lipgloss.NewStyle()
			if i == m.projectCursor {
				style = style.Bold(true).Foreground(lipgloss.Color("255"))
			}
			b.WriteString(cursor + style.Render(name) + mark + "\n")
		}
	}
	b.WriteString("\n" + lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("  j/k: move  enter: open  n: new  esc: cancel"))
	return b.String()
}

func (m AppModel) renderNewProjectPrompt() string {
	var b strings.Builder
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("  New Project")
	b.WriteString("\n" + title + "\n\n")
	b.WriteString("  Name: " + m.newProjectInput.View() + "\n")
	b.WriteString("\n" + lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("  enter: save  esc: cancel"))
	return b.String()
}

// NewAppModel creates a new AppModel.
func NewAppModel(s store.Store, p *proxy.Proxy, sc *scope.Manager) *AppModel {
	ws := workspace.NewManager()

	// Create the initial history pane.
	history := NewHistoryModel(s, sc, 80, 24)
	ws.AddPane(history)

	ps, _ := project.NewStore("")

	// Keep m.proxy a true nil interface when there is no proxy, so the
	// m.proxy != nil guards work.
	var ic interceptController
	if p != nil {
		ic = p
	}

	return &AppModel{
		store:        s,
		proxy:        ic,
		scopeMgr:     sc,
		repeaterSvc:  repeater.NewHTTPService(sc),
		ws:           ws,
		history:      history,
		help:         help.New(),
		projectStore: ps,
	}
}

func (m *AppModel) syncStatusBar() {
	if m.ws == nil {
		return
	}
	addr := m.proxyAddr
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	scopeInfo := "all hosts"
	if m.scopeMgr != nil {
		scopeInfo = fmt.Sprintf("%s (%d rules)", m.scopeMgr.ActivePresetName(), len(m.scopeMgr.Rules()))
	}
	m.ws.SetStatus(workspace.StatusBar{
		ProxyStatus: addr,
		ScopeInfo:   scopeInfo,
	})
}

func (m AppModel) renderTopBar() string {
	focusedTitle := ""
	if m.ws != nil {
		if fp := m.ws.FocusedPane(); fp != nil {
			focusedTitle = fp.View.Title()
		}
	}
	pausedCount := 0
	if m.interceptModel != nil {
		pausedCount = m.interceptModel.Len()
	}

	brand := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color(colAccent)).Render(" ◈ OUROBOROS ")
	tab := func(num, name string, active bool) string {
		label := fmt.Sprintf(" %s %s ", num, name)
		if active {
			return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color("238")).Render(label)
		}
		return lipgloss.NewStyle().Foreground(lipgloss.Color("248")).Render(label)
	}

	interceptLabel := "Intercept"
	if pausedCount > 0 {
		interceptLabel = fmt.Sprintf("Intercept(%d)", pausedCount)
	}

	left := brand + " "
	for _, ws := range workspaceSlots {
		name := ws.name
		if ws.key == "4" {
			name = interceptLabel
		}
		if m.width < 140 && ws.key != "4" {
			// Compact labels on narrow terminals.
			name = name[:min(len(name), 4)]
		}
		left += tab(ws.key, name, focusedTitle == ws.title)
	}

	var rightParts []string
	if m.activeProject != "" {
		rightParts = append(rightParts, lipgloss.NewStyle().Foreground(lipgloss.Color(colAccent)).Render("proj:"+m.activeProject))
	}
	if m.interceptEnabled {
		rightParts = append(rightParts, lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Background(lipgloss.Color(colRed)).Render(" ● INTERCEPT ON "))
	} else {
		rightParts = append(rightParts, lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("○ intercept off"))
	}
	addr := m.proxyAddr
	if addr == "" {
		addr = ":8080"
	}
	rightParts = append(rightParts, lipgloss.NewStyle().Foreground(lipgloss.Color("248")).Render(addr+" "))
	right := strings.Join(rightParts, " ")

	gap := max(1, m.width-lipgloss.Width(left)-lipgloss.Width(right))
	bar := left + strings.Repeat(" ", gap) + right
	return lipgloss.NewStyle().Width(m.width).Background(lipgloss.Color("235")).Render(bar)
}

func (m AppModel) renderHelpOverlay() string {
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colAccent)).Render("  ◈ Ouroboros — Keyboard Reference")
	sec := func(name string) string {
		return "\n  " + lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colYellow)).Render(name) + "\n"
	}
	row := func(k, desc string) string {
		return fmt.Sprintf("    %-16s %s\n", lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255")).Render(k), desc)
	}

	var b strings.Builder
	b.WriteString("\n" + title + "\n")
	b.WriteString(sec("Navigation & Workspaces"))
	b.WriteString(row("1 … 9", "Target · Proxy · Repeater · Intercept · Issues · Decoder · Comparer · Logger · Scope"))
	b.WriteString(row("0", "Open another HTTP History pane"))
	b.WriteString(row("Ctrl+P or :", "Command palette (recon, sequencer, match-replace, options, extensions, …)"))
	b.WriteString(row("Ctrl+S", "Send selected flow to Repeater / Comparer / Decoder / Sequencer / extension"))
	b.WriteString(row("Ctrl+E", "Edit the selected request (or paused response) in $EDITOR"))
	b.WriteString(row("I / z", "Inspector for the selected flow / zoom the focused pane"))
	b.WriteString(row("Ctrl+h/j/k/l", "Move focus between split panes"))
	b.WriteString(row("Ctrl+w s / v", "Horizontal / vertical split; Ctrl+w c close; Ctrl+w o only"))
	b.WriteString(row("?", "Toggle this keyboard reference"))

	b.WriteString(sec("HTTP History (Burp/Caido Inspector)"))
	b.WriteString(row("j / k", "Move selection (updates live Request/Response split preview)"))
	b.WriteString(row("/", "Filter: text, or query language e.g. host:api status:4xx method:POST -ext:js"))
	b.WriteString(row("v / tab", "Toggle live split preview / switch Request & Response preview tab"))
	b.WriteString(row("Enter", "Open full-screen Flow Detail (tab: All/Req/Resp, p: pretty JSON)"))
	b.WriteString(row("r", "Send selected flow to Repeater"))
	b.WriteString(row("y", "Copy selected flow as a shell-safe cURL command"))
	b.WriteString(row("s / f / p", "Toggle host scope / filter in-scope only / switch scope preset"))
	b.WriteString(row("C / D", "Clear display (keep DB) / wipe persisted history (with confirm)"))

	b.WriteString(sec("Intercept & Repeater"))
	b.WriteString(row("T", "Toggle request interception ON/OFF (responses: :options)"))
	b.WriteString(row("e / f / d", "Edit intercepted request / Forward / Drop"))
	b.WriteString(row("i / esc", "Enter / exit INSERT mode in Repeater or Intercept editor"))
	b.WriteString(row("enter / s / F5", "Send request in Repeater (F5 or Ctrl+J works in INSERT mode)"))
	b.WriteString(row("R / p / y", "Toggle Follow Redirects / Pretty JSON / Copy edited cURL"))
	b.WriteString(row("[ ] t X", "Repeater tabs: previous / next / new / close"))
	b.WriteString(row("< > H", "Repeater: step through send history / toggle HTTP/2"))

	b.WriteString(sec("Projects & Command Bar"))
	b.WriteString(row("N / P", "New project / Switch saved project"))
	b.WriteString(row(":w / :e / :ls", "Save project / Load project / List saved projects"))
	b.WriteString(row(":clear / :wipe", "Clear display / Wipe SQLite history; :q quit"))

	b.WriteString("\n  " + lipgloss.NewStyle().Foreground(lipgloss.Color(colMuted)).Render("Press ?, esc, or q to close"))
	return b.String()
}
