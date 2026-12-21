package tui

import (
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
)

// handleKey routes a key press: quit, then the open overlay, then global
// shortcuts, then the focused pane.
func (m *AppModel) handleKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if v.String() == "ctrl+c" { // the only unconditional quit key
		return m.quit()
	}
	m.toast = "" // a toast lasts until the next key

	switch {
	case m.showHelp:
		switch v.String() {
		case "?", "esc", "q":
			m.showHelp = false
			m.helpScroll = 0
		case "j", "down":
			m.scrollHelp(1)
		case "k", "up":
			m.scrollHelp(-1)
		case "pgdown", "space", "ctrl+d":
			m.scrollHelp(m.helpHeight())
		case "pgup", "ctrl+u":
			m.scrollHelp(-m.helpHeight())
		}
		return m, nil
	case m.confirmWipe:
		return m.handleConfirmWipeKey(v)
	case m.sendTo != nil:
		return m.handleSendToKey(v)
	case m.floating != nil:
		return m, m.handleFloatingKey(v)
	case m.projectPicker:
		return m.handleProjectPickerKey(v)
	case m.creatingProject:
		return m.handleNewProjectKey(v)
	case m.commandMode:
		return m.handleCommandKey(v)
	}

	focused := m.focusedView()
	if focused == nil || !focused.IsEditing() {
		switch v.String() {
		case ":", "ctrl+p":
			m.commandMode = true
			m.paletteIdx = 0
			m.commandInput = newPrompt("")
			return m, textinput.Blink
		case "ctrl+s":
			return m, m.openSendTo()
		case "ctrl+e":
			return m, m.handleEditorKey()
		}
	}
	for _, handle := range []func(tea.KeyPressMsg) (bool, tea.Cmd){
		m.handleGlobalKey, m.handleHistoryKey, m.handleInterceptKey,
	} {
		if handled, cmd := handle(v); handled {
			return m, cmd
		}
	}
	return m, m.updatePanes(v)
}

// handleFloatingKey routes keys while a floating window is open.
func (m *AppModel) handleFloatingKey(v tea.KeyPressMsg) tea.Cmd {
	// A view in insert mode gets every key: 'q' is a letter to type and esc
	// returns it to normal mode. Closing here would discard the user's edits.
	if !m.floating.IsEditing() {
		switch v.String() {
		case "esc", "q":
			m.closeFloating() // a paused flow stays paused until f or d
			return nil
		case "ctrl+s":
			return m.openSendTo()
		case "ctrl+e":
			return m.handleEditorKey()
		}
	}
	var cmd tea.Cmd
	m.floating, cmd = m.floating.Update(v)
	return cmd
}

// handleGlobalKey processes shortcuts that work from any pane, unless the
// pane is taking text input or claims the key for itself.
func (m *AppModel) handleGlobalKey(v tea.KeyPressMsg) (bool, tea.Cmd) {
	focused := m.focusedView()
	if focused == nil || focused.IsEditing() {
		return false, nil
	}
	k := v.String()
	if owner, ok := focused.(keyOwner); ok && owner.OwnsKey(k) && !alwaysGlobal(k) {
		return false, nil
	}
	switch k {
	case "0":
		// Always a new History pane; 2 goes to the existing one.
		return true, m.openHistoryPane()
	case "1", "2", "3", "4", "5", "6", "7", "8", "9":
		return true, m.openWorkspace(k)
	case "i":
		return m.importSelectedFlowAsScope()
	case "N":
		return true, m.promptNewProject()
	case "P":
		return true, m.openProjectPicker()
	case "T":
		return true, m.toggleIntercept()
	case "I":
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

// alwaysGlobal reports keys no view may claim, so switching workspaces and
// opening the help always work.
func alwaysGlobal(k string) bool {
	return k == "?" || len(k) == 1 && k[0] >= '0' && k[0] <= '9'
}

// handleHistoryKey handles the shortcuts of a focused History pane.
func (m *AppModel) handleHistoryKey(v tea.KeyPressMsg) (bool, tea.Cmd) {
	history, ok := m.focusedView().(*HistoryModel)
	// While a Ctrl+w prefix or a text input is active the pane gets the key.
	if !ok || m.ws.WaitingForWindow() || history.IsEditing() {
		return false, nil
	}
	switch v.String() {
	case "q":
		_, cmd := m.quit()
		return true, cmd
	case "enter":
		if flow := history.SelectedFlow(); flow != nil {
			detail := NewDetailModel(flow, m.width, m.height)
			return true, m.openFloating(&detailView{DetailModel: &detail, id: m.nextViewID("detail")})
		}
	case "r":
		if flow := history.SelectedFlow(); flow != nil {
			return true, m.openRepeaterFor(flow, true)
		}
	case "w":
		return true, m.openWebSocketsFor(history.SelectedFlow())
	case "s":
		return true, m.toggleHostScope(history.SelectedFlow())
	case "y":
		m.toast = copyCurlNote(buildCurlFromFlow(history.SelectedFlow()))
	case "f":
		history.ToggleScopeFilter()
	case "p":
		history.OpenPresetPicker()
	case "C":
		m.clearAllHistoryScreens()
	case "D":
		m.confirmWipe = true
	default:
		return false, nil
	}
	return true, nil
}
