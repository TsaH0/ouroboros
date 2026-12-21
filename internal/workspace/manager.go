package workspace

import (
	"fmt"
	"slices"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// StatusBar holds dynamic status information for the workspace footer.
type StatusBar struct {
	ProxyStatus string
	ScopeInfo   string
}

// Command identifies a workspace-level action requested by a key sequence.
type Command string

const (
	CommandSplitHorizontal Command = "split-horizontal"
	CommandSplitVertical   Command = "split-vertical"
)

// CommandMsg is emitted after a workspace command prefix is completed.
// The application supplies the concrete view to split into the layout.
type CommandMsg struct {
	Action Command
}

// AllClosedMsg is emitted when the last pane is closed, leaving no panes.
// The application should quit in response.
type AllClosedMsg struct{}

// WaitingForWindow returns true when a Ctrl+w prefix is active
// and the manager is waiting for the next key.
func (m *Manager) WaitingForWindow() bool { return m.waitingForWindow }

// Manager owns the layout tree and routes events to panes.
type Manager struct {
	layout           *Layout
	focusedID        string
	status           StatusBar
	width            int
	height           int
	waitingForWindow bool // Ctrl+w prefix active
	zoomed           bool
}

// NewManager creates a new workspace manager.
func NewManager() *Manager {
	return &Manager{}
}

// Layout returns the root layout node.
func (m *Manager) Layout() *Layout {
	return m.layout
}

// FocusedPane returns the currently focused pane, or nil.
func (m *Manager) FocusedPane() *Pane {
	if m.layout == nil || m.focusedID == "" {
		return nil
	}
	return m.layout.FindPaneByID(m.focusedID)
}

// AddPane adds a pane as the root layout, replacing any existing layout.
func (m *Manager) AddPane(v View) *Pane {
	p := &Pane{
		ID:      v.ID(),
		View:    v,
		Focused: true,
		Width:   m.width,
		Height:  m.height,
	}
	m.layout = NewLeaf(p)
	m.focusedID = p.ID
	v.Focus()
	m.Resize(m.width, m.height)
	return p
}

// SplitHSplit splits the focused pane horizontally (left/right) with a new view.
func (m *Manager) SplitHSplit(v View) *Pane {
	return m.split(LayoutHSplit, v)
}

// SplitVSplit splits the focused pane vertically (top/bottom) with a new view.
func (m *Manager) SplitVSplit(v View) *Pane {
	return m.split(LayoutVSplit, v)
}

// Smallest pane that is still comfortable to use when Open places a view.
const (
	minPaneWidth  = 70
	minPaneHeight = 14
)

// Open places v where the focused pane has room: beside it, else below it.
// If neither half would be usable, v fills the workspace (zoomed) and the
// other panes stay a focus change or an unzoom away.
func (m *Manager) Open(v View) *Pane {
	focused := m.FocusedPane()
	if focused == nil {
		return m.AddPane(v)
	}
	switch {
	case m.width == 0, focused.Width >= 2*minPaneWidth: // size not known yet, or wide
		return m.SplitHSplit(v)
	case focused.Height >= 2*minPaneHeight:
		return m.SplitVSplit(v)
	}
	m.zoomed = true
	return m.SplitVSplit(v)
}

func (m *Manager) split(kind LayoutKind, v View) *Pane {
	if m.layout == nil {
		return m.AddPane(v)
	}

	focused := m.FocusedPane()
	if focused == nil {
		return m.AddPane(v)
	}

	newPane := &Pane{
		ID:      v.ID(),
		View:    v,
		Focused: true,
		Width:   focused.Width,
		Height:  focused.Height,
	}

	// Find the leaf node containing the focused pane and replace it with a split.
	m.layout = m.replaceLeaf(m.layout, focused.ID, kind, newPane)
	m.focusedID = newPane.ID
	v.Focus()
	m.Resize(m.width, m.height)
	return newPane
}

// replaceLeaf finds the leaf with the given ID and replaces it with a split.
func (m *Manager) replaceLeaf(node *Layout, id string, kind LayoutKind, newPane *Pane) *Layout {
	if node == nil {
		return nil
	}
	if node.Kind == LayoutLeaf && node.Pane != nil && node.Pane.ID == id {
		oldPane := node.Pane
		oldPane.Focused = false
		oldPane.View.Blur()

		switch kind {
		case LayoutHSplit:
			return NewHSplit(NewLeaf(oldPane), NewLeaf(newPane), 0.5)
		case LayoutVSplit:
			return NewVSplit(NewLeaf(oldPane), NewLeaf(newPane), 0.5)
		default:
			return NewLeaf(newPane)
		}
	}
	if node.Left != nil {
		node.Left = m.replaceLeaf(node.Left, id, kind, newPane)
	}
	if node.Right != nil {
		node.Right = m.replaceLeaf(node.Right, id, kind, newPane)
	}
	return node
}

// CloseFocused removes the focused pane. If it's the last pane, the layout becomes nil.
func (m *Manager) CloseFocused() {
	if m.focusedID == "" {
		return
	}
	m.ClosePane(m.focusedID)
}

// ClosePane removes the pane with the given ID, focused or not. Focus stays
// where it was unless the focused pane itself was closed, in which case the
// first remaining pane gets it. An unknown ID is a no-op.
func (m *Manager) ClosePane(id string) {
	if m.layout == nil || m.layout.FindPaneByID(id) == nil {
		return
	}
	if len(m.layout.Panes()) <= 1 {
		m.layout = nil
		m.focusedID = ""
		m.zoomed = false
		return
	}
	m.layout = m.removeLeaf(m.layout, id)
	if m.layout.FindPaneByID(m.focusedID) == nil {
		if panes := m.layout.Panes(); len(panes) > 0 {
			m.focusPane(panes[0].ID)
		}
	}
	if len(m.layout.Panes()) == 1 {
		m.zoomed = false
	}
	m.Resize(m.width, m.height)
}

// removeLeaf removes the leaf with the given ID, replacing its parent with the sibling.
func (m *Manager) removeLeaf(node *Layout, id string) *Layout {
	if node == nil {
		return nil
	}
	if node.Kind == LayoutLeaf {
		if node.Pane != nil && node.Pane.ID == id {
			return nil // This leaf is being removed.
		}
		return node
	}

	// Only when the target is a direct leaf child does this split collapse
	// into the sibling. If the target is deeper, recurse; collapsing here
	// would throw away the target's own sibling as well.
	if isLeafWithID(node.Left, id) {
		return node.Right
	}
	if isLeafWithID(node.Right, id) {
		return node.Left
	}

	// Recurse.
	if node.Left != nil {
		node.Left = m.removeLeaf(node.Left, id)
	}
	if node.Right != nil {
		node.Right = m.removeLeaf(node.Right, id)
	}
	return node
}

// CloseAllButFocused removes all panes except the focused one.
func (m *Manager) CloseAllButFocused() {
	if m.layout == nil || m.focusedID == "" {
		return
	}
	focused := m.FocusedPane()
	if focused == nil {
		return
	}
	m.layout = NewLeaf(focused)
	focused.Focused = true
	m.zoomed = false
	m.Resize(m.width, m.height)
}

// FocusNext moves focus to the next pane in the layout.
func (m *Manager) FocusNext() { m.cycleFocus(1) }

// FocusPrev moves focus to the previous pane.
func (m *Manager) FocusPrev() { m.cycleFocus(-1) }

func (m *Manager) cycleFocus(step int) {
	if m.layout == nil {
		return
	}
	panes := m.layout.Panes()
	if len(panes) < 2 {
		return
	}
	i := slices.IndexFunc(panes, func(p *Pane) bool { return p.ID == m.focusedID })
	m.focusPane(panes[(max(i, 0)+step+len(panes))%len(panes)].ID)
}

// FocusLeft moves focus to the pane to the left (in a horizontal split).
func (m *Manager) FocusLeft() {
	m.FocusPrev()
}

// FocusRight moves focus to the pane to the right.
func (m *Manager) FocusRight() {
	m.FocusNext()
}

// FocusUp moves focus up.
func (m *Manager) FocusUp() {
	m.FocusPrev()
}

// FocusDown moves focus down.
func (m *Manager) FocusDown() {
	m.FocusNext()
}

// Equalize resets all split weights to 0.5.
func (m *Manager) Equalize() {
	m.equalize(m.layout)
	m.Resize(m.width, m.height)
}

func (m *Manager) equalize(node *Layout) {
	if node == nil {
		return
	}
	if node.Kind == LayoutHSplit || node.Kind == LayoutVSplit {
		node.Weight = 0.5
		m.equalize(node.Left)
		m.equalize(node.Right)
	}
}

// SetStatus updates the status bar.
func (m *Manager) SetStatus(s StatusBar) {
	m.status = s
}

// ToggleZoom shows only the focused pane (again to restore the layout).
func (m *Manager) ToggleZoom() {
	m.zoomed = !m.zoomed
	m.Resize(m.width, m.height)
}

// Zoomed reports whether the focused pane fills the workspace.
func (m *Manager) Zoomed() bool { return m.zoomed }

// Update dispatches a message to all panes and handles keyboard routing.
func (m *Manager) Update(msg tea.Msg) tea.Cmd {
	switch v := msg.(type) {
	case tea.KeyPressMsg:
		return m.handleKeyPress(v)
	case tea.WindowSizeMsg:
		m.width = v.Width
		m.height = v.Height
		m.Resize(m.width, m.height)
		return nil
	case tea.MouseMsg:
		// Mouse wheels / clicks go only to the pane under cursor,
		// falling back to the focused pane. Broadcasting to all panes
		// makes scrolling the right pane also scroll the left.
		mPos := v.Mouse()
		if target := m.paneAt(mPos.X, mPos.Y); target != nil {
			updated, cmd := target.View.Update(msg)
			target.View = updated
			return cmd
		}
		return m.updateFocused(msg)
	default:
		// Dispatch to all panes (flows, preset changes, ticks, etc.).
		return m.dispatchToAll(msg)
	}
}

func (m *Manager) handleKeyPress(v tea.KeyPressMsg) tea.Cmd {
	// A view taking text input gets every key: ctrl+h is backspace in many
	// terminals, and ctrl+w and ctrl+k delete text.
	if p := m.FocusedPane(); p != nil && p.View.IsEditing() && !m.waitingForWindow {
		return m.updateFocused(v)
	}

	// Ctrl+w prefix handling.
	if m.waitingForWindow {
		m.waitingForWindow = false
		switch {
		case key.Matches(v, key.NewBinding(key.WithKeys("s"))):
			return func() tea.Msg {
				return CommandMsg{Action: CommandSplitHorizontal}
			}
		case key.Matches(v, key.NewBinding(key.WithKeys("v"))):
			return func() tea.Msg {
				return CommandMsg{Action: CommandSplitVertical}
			}
		case key.Matches(v, key.NewBinding(key.WithKeys("c"))):
			m.CloseFocused()
			if m.layout == nil {
				return func() tea.Msg { return AllClosedMsg{} }
			}
			return nil
		case key.Matches(v, key.NewBinding(key.WithKeys("o"))):
			m.CloseAllButFocused()
			return nil
		case key.Matches(v, key.NewBinding(key.WithKeys("="))):
			m.Equalize()
			return nil
		default:
			// Pass through to the focused pane.
		}
	}

	// Check for Ctrl+w prefix.
	if key.Matches(v, key.NewBinding(key.WithKeys("ctrl+w"))) {
		m.waitingForWindow = true
		return nil
	}

	// Directional focus movement.
	switch {
	case key.Matches(v, key.NewBinding(key.WithKeys("ctrl+h"))):
		m.FocusLeft()
		return nil
	case key.Matches(v, key.NewBinding(key.WithKeys("ctrl+l"))):
		m.FocusRight()
		return nil
	case key.Matches(v, key.NewBinding(key.WithKeys("ctrl+j"))):
		m.FocusDown()
		return nil
	case key.Matches(v, key.NewBinding(key.WithKeys("ctrl+k"))):
		m.FocusUp()
		return nil
	}

	return m.updateFocused(v)
}

func (m *Manager) updateFocused(msg tea.Msg) tea.Cmd {
	p := m.FocusedPane()
	if p == nil {
		return nil
	}
	updated, cmd := p.View.Update(msg)
	p.View = updated
	return cmd
}

func (m *Manager) dispatchToAll(msg tea.Msg) tea.Cmd {
	if m.layout == nil {
		return nil
	}
	var cmds []tea.Cmd
	for _, p := range m.layout.Panes() {
		updated, cmd := p.View.Update(msg)
		p.View = updated
		if cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	if len(cmds) > 0 {
		return tea.Batch(cmds...)
	}
	return nil
}

// Resize recalculates all pane dimensions.
func (m *Manager) Resize(width, height int) {
	m.width = width
	m.height = height
	if m.layout == nil {
		return
	}
	m.layout.Resize(width, height-chromeHeight)
	m.fitZoomed()
}

// chromeHeight is the help bar plus the status bar.
const chromeHeight = 2

// fitZoomed gives the focused pane the whole workspace while zoomed.
func (m *Manager) fitZoomed() {
	if p := m.FocusedPane(); m.zoomed && p != nil {
		NewLeaf(p).Resize(m.width, m.height-chromeHeight)
	}
}

// View renders the full workspace including help bar and status bar.
func (m *Manager) View() string {
	if m.layout == nil {
		return ""
	}

	focused := m.FocusedPane()
	var content string
	if m.zoomed && focused != nil {
		content = focused.Render()
	} else {
		content = m.layout.Render()
	}

	// Help bar — shows the focused pane's keybindings plus workspace-global keys.
	helpText := ""
	if focused != nil {
		helpText = focused.View.HelpText()
	}
	const workspaceKeys = "^h/j/k/l:focus ^w:split 1-9:tools ^p:palette ^s:send-to z:zoom ?:help"
	if helpText != "" {
		helpText += "  "
	}
	helpText += workspaceKeys

	// Status bar.
	focusedTitle := ""
	if focused != nil {
		focusedTitle = focused.View.Title()
	}
	if n := len(m.layout.Panes()); m.zoomed && n > 1 {
		focusedTitle += fmt.Sprintf(" [zoomed, %d panes, z: show all]", n)
	}
	statusText := fmt.Sprintf(" %s | proxy: %s | scope: %s | %s",
		focusedTitle,
		m.status.ProxyStatus,
		m.status.ScopeInfo,
		time.Now().Format("15:04:05"),
	)
	return content + "\n" + m.bar(helpText) + "\n" + m.bar(statusText)
}

// bar renders one full-width line. Longer text is cut: a wrapped bar would
// push the panes off the screen.
func (m *Manager) bar(text string) string {
	return lipgloss.NewStyle().
		Width(m.width).
		Background(lipgloss.Color("236")).
		Foreground(lipgloss.Color("250")).
		Render(ansi.Truncate(text, m.width, "…"))
}

// focusPane sets focus to the pane with the given ID.
func (m *Manager) focusPane(id string) {
	for _, p := range m.layout.Panes() {
		if p.ID == id {
			p.Focused = true
			p.View.Focus()
		} else if p.Focused {
			p.Focused = false
			p.View.Blur()
		}
	}
	m.focusedID = id
	if m.zoomed {
		m.layout.Resize(m.width, m.height-chromeHeight) // the old pane returns to its slot
		m.fitZoomed()
	}
}

// FocusPane sets focus to the pane with the given ID (public).
func (m *Manager) FocusPane(id string) {
	m.focusPane(id)
}

// paneAt returns the pane containing terminal coordinates (x,y), or nil.
// Coordinates are 0-indexed. The layout occupies y < height-2 (above help/status).
func (m *Manager) paneAt(x, y int) *Pane {
	if m.layout == nil || m.width == 0 || m.height == 0 {
		return nil
	}
	if y >= m.height-2 || x < 0 || x >= m.width || y < 0 {
		return nil // over help/status bar or out of bounds
	}
	if m.zoomed {
		return m.FocusedPane()
	}
	return m.layout.paneAt(x, y, 0, 0, m.width, m.height-2)
}

func isLeafWithID(node *Layout, id string) bool {
	return node != nil && node.Kind == LayoutLeaf && node.Pane != nil && node.Pane.ID == id
}
