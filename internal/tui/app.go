package tui

import (
	"context"
	"errors"
	"fmt"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/project"
	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// AppModel is the top-level Bubble Tea model. It owns the workspace of panes,
// the overlays drawn over it, and the services the views act on.
//
// The methods are grouped by file: app_keys (shortcuts), app_commands (palette
// and ":" commands), app_panes (opening and closing views), app_intercept,
// app_projects, app_tools (send-to and engine-backed tools) and app_view.
type AppModel struct {
	// Services.
	store        store.Store
	proxy        interceptController // nil when running without a proxy
	repeaterSvc  repeater.Service
	reconMgr     *recon.Engine
	scopeMgr     *scope.Manager
	projectStore *project.Store
	eng          *engine.Engine // nil in unit tests that build a bare AppModel

	// Workspace.
	ws             *workspace.Manager
	interceptModel *InterceptModel   // queue of paused flows; outlives its pane
	repeaterTabs   *repeaterTabsView // workspace 3; outlives its pane too
	fuzz           *fuzzerView       // so does a running attack
	viewSeq        uint64
	width, height  int
	ready          bool
	quitting       bool

	// Overlays, at most one of which takes the keys (see handleKey).
	showHelp        bool
	helpScroll      int // first help line shown
	confirmWipe     bool
	sendTo          *sendToMenu
	floating        workspace.View
	projectPicker   bool
	projectList     []string
	projectCursor   int
	creatingProject bool
	newProjectInput textinput.Model
	commandMode     bool
	commandInput    textinput.Model
	paletteIdx      int

	// Status.
	toast                  string
	proxyAddr              string
	activeProject          string
	interceptEnabled       bool
	reconProgressListening bool
}

// NewAppModel creates the UI with a single History pane.
func NewAppModel(s store.Store, p *proxy.Proxy, sc *scope.Manager) *AppModel {
	ws := workspace.NewManager()
	ws.AddPane(NewHistoryModel(s, sc, 80, 24))

	m := &AppModel{
		store:       s,
		scopeMgr:    sc,
		repeaterSvc: repeater.NewHTTPService(sc),
		ws:          ws,
	}
	// Keep m.proxy a true nil interface when there is no proxy, so the
	// m.proxy != nil guards work.
	if p != nil {
		m.proxy = p
	}
	return m
}

// SetEngine attaches the engine: the tool workspaces, recorded Repeater sends
// with timing, and response interception become available.
func (m *AppModel) SetEngine(e *engine.Engine) {
	m.eng = e
	if e != nil {
		m.repeaterSvc = e.Repeater
		if e.Recon != nil {
			m.reconMgr = e.Recon
		}
	}
}

// SetProxyAddr records the proxy listen address for the top and status bars.
func (m *AppModel) SetProxyAddr(addr string) {
	m.proxyAddr = addr
	m.syncStatusBar()
}

// SetReconEngine sets the recon engine (called from main).
func (m *AppModel) SetReconEngine(engine *recon.Engine) { m.reconMgr = engine }

func (m *AppModel) Init() tea.Cmd {
	if m.eng != nil {
		return toolTick()
	}
	return nil
}

// Update handles application-level messages and passes the rest to the panes.
func (m *AppModel) Update(mgs tea.Msg) (tea.Model, tea.Cmd) {
	switch v := mgs.(type) {
	// Input.
	case tea.KeyPressMsg:
		return m.handleKey(v)
	case tea.PasteMsg:
		return m, m.handlePaste(v)
	case tea.WindowSizeMsg:
		m.width, m.height, m.ready = v.Width, v.Height, true
		if m.floating != nil {
			m.floating.Resize(m.floatingSize())
		}
		m.syncStatusBar()
		return m, m.updatePanes(tea.WindowSizeMsg{Width: v.Width, Height: max(6, v.Height-1)})

	// UI messages.
	case toastMsg:
		m.toast = string(v)
		return m, nil
	case toolTickMsg:
		return m, tea.Batch(m.updatePanes(v), toolTick())
	case fuzzTickMsg:
		return m, m.fuzz.tick() // also while its pane is closed
	case fuzzOpenMsg:
		detail := NewDetailModel(v.flow, m.width, m.height)
		return m, m.openFloating(&detailView{DetailModel: &detail, id: m.nextViewID("detail")})
	case fuzzCompareMsg:
		m.sendToComparer(0, v.baseline, false)
		return m, m.sendToComparer(1, v.flow, false)
	case editorDoneMsg:
		return m, m.handleEditorDone(v)
	case workspace.CommandMsg:
		return m, m.handleWorkspaceCommand(v)
	case workspace.AllClosedMsg:
		return m.quit()
	case backToListMsg:
		if m.floating != nil {
			m.closeFloating()
			return m, nil
		}
		if m.ws != nil {
			m.ws.CloseFocused()
			if m.ws.Layout() == nil {
				return m.quit()
			}
		}
		return m, nil
	case detailOpenRepeaterMsg:
		return m, m.openRepeaterFor(v.flow, m.floating != nil)

	// Interception.
	case msg.InterceptionRequired:
		return m, m.queuePausedRequest(v.FlowID)
	case msg.ResponseInterceptionRequired:
		if v.Flow == nil {
			return m, nil
		}
		m.ensureInterceptModel()
		m.interceptModel.AddResponse(v.Flow)
		return m, m.showInterceptQueue()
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
	case forwardEditedMsg:
		if err := m.forwardEdited(v); err != nil {
			return m, toast("✗ Not forwarded: %v", err)
		}
		return m, m.finishInterceptedFlow(v.flow.ID)
	case msg.FlowCompleted:
		// Covers flows that end without a decision: timeout, client gone.
		if m.interceptModel != nil && v.Flow != nil {
			m.interceptModel.RemoveFlow(v.Flow.ID)
		}
		return m, m.updatePanes(v)

	// Recon.
	case reconRunMsg:
		return m, m.runRecon(v.target)
	case recon.ProgressUpdate:
		// waitForReconProgress delivers one update per call; re-arm it so the
		// next update is read too (otherwise the engine's buffer fills up).
		cmd := m.updatePanes(v)
		if m.reconMgr != nil {
			cmd = tea.Batch(cmd, waitForReconProgress(m.reconMgr.ProgressChan()))
		}
		return m, cmd
	case reconResultMsg:
		cmd := m.updatePanes(v)
		if v.saveErr != nil {
			cmd = tea.Batch(cmd, toast("✗ Recon results were not saved: %v", v.saveErr))
		}
		return m, cmd

	// Repeater.
	case repeaterSendMsg:
		return m, m.sendRepeater(v)
	case repeaterResultMsg, repeaterScopeBlockMsg:
		return m, m.deliverToRepeaters(v)
	}

	return m, m.updatePanes(mgs)
}

func (m *AppModel) quit() (tea.Model, tea.Cmd) {
	m.quitting = true
	return m, tea.Quit
}

// updatePanes passes a message to the workspace, which routes keys to the
// focused pane and broadcasts everything else.
func (m *AppModel) updatePanes(mgs tea.Msg) tea.Cmd {
	if m.ws == nil {
		return nil
	}
	return m.ws.Update(mgs)
}

// handlePaste sends pasted text to whatever is taking text input.
func (m *AppModel) handlePaste(v tea.PasteMsg) tea.Cmd {
	var cmd tea.Cmd
	switch {
	case m.floating != nil:
		m.floating, cmd = m.floating.Update(v)
	case m.creatingProject:
		m.newProjectInput, cmd = m.newProjectInput.Update(v)
	case m.commandMode:
		m.commandInput, cmd = m.commandInput.Update(v)
	default:
		cmd = m.updatePanes(v)
	}
	return cmd
}

// ----------------------------------------------------------------- Recon --

func waitForReconProgress(ch <-chan recon.ProgressUpdate) tea.Cmd {
	return func() tea.Msg {
		update, ok := <-ch
		if !ok {
			return nil
		}
		return update
	}
}

// runRecon runs the pipeline in the background and stores its result.
func (m *AppModel) runRecon(target string) tea.Cmd {
	if m.reconMgr == nil {
		return func() tea.Msg { return reconResultMsg{err: errors.New("recon engine is not configured")} }
	}
	mgr, eng := m.reconMgr, m.eng
	run := func() tea.Msg {
		ctx := context.Background()
		res := reconResultMsg{}
		res.summary, res.err = mgr.Run(ctx, target)
		if eng != nil && res.summary != nil {
			res.saveErr = eng.RecordRecon(ctx, res.summary)
		}
		return res
	}
	if m.reconProgressListening {
		return run
	}
	m.reconProgressListening = true
	return tea.Batch(run, waitForReconProgress(mgr.ProgressChan()))
}

// -------------------------------------------------------------- Repeater --

// repeaterTimeout bounds one Repeater send.
const repeaterTimeout = 60 * time.Second

// sendRepeater sends a Repeater request. If its flow is paused by the
// interceptor, the edited request is forwarded there instead of being
// replayed separately.
func (m *AppModel) sendRepeater(v repeaterSendMsg) tea.Cmd {
	if m.proxy != nil && v.flow != nil && m.proxy.IsInterceptPending(v.flow.ID) {
		if err := m.forwardEdited(forwardEditedMsg{flow: v.flow, edits: v.edits}); err != nil {
			return m.deliverToRepeaters(repeaterResultMsg{err: fmt.Errorf("not forwarded: %w", err), origin: v.origin})
		}
		// Close the repeater that sent it (floating or a pane, focused or
		// not), plus every other view of the now-released flow.
		m.closeView(v.origin)
		return m.finishInterceptedFlow(v.flow.ID)
	}
	send := m.replay
	if m.eng != nil {
		send = m.sendRecorded
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), repeaterTimeout)
		defer cancel()
		res := send(ctx, v)
		if errors.Is(res.err, repeater.ErrOutOfScope) {
			return repeaterScopeBlockMsg{origin: v.origin}
		}
		res.origin = v.origin
		return res
	}
}

// sendRecorded sends through the engine: recorded, timed, with session rules.
func (m *AppModel) sendRecorded(ctx context.Context, v repeaterSendMsg) repeaterResultMsg {
	res, err := m.eng.Repeater.Send(ctx, v.flow, v.edits, v.http2, v.override)
	if err != nil {
		return repeaterResultMsg{err: err}
	}
	return repeaterResultMsg{resp: res.Response, duration: res.Timing.Total, timing: res.Timing.String(), flow: res.Flow}
}

// replay sends without an engine.
func (m *AppModel) replay(ctx context.Context, v repeaterSendMsg) repeaterResultMsg {
	replay := m.repeaterSvc.Replay
	if v.override {
		replay = m.repeaterSvc.ReplayOverride
	}
	start := time.Now()
	resp, err := replay(ctx, v.flow, v.edits)
	return repeaterResultMsg{resp: resp, err: err, duration: time.Since(start)}
}

// deliverToRepeaters hands a replay result to the panes and to the repeaters
// a workspace broadcast would miss: the floating one, and the tabs while
// their pane is closed. Each ignores results addressed to another one.
func (m *AppModel) deliverToRepeaters(result tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	if rv, ok := m.floating.(*repeaterView); ok {
		m.floating, cmd = rv.Update(result)
	}
	if m.repeaterTabs != nil && m.findView(is[*repeaterTabsView]) == nil {
		m.repeaterTabs.Update(result)
	}
	return tea.Batch(cmd, m.updatePanes(result))
}
