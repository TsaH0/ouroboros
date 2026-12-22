package tui

import (
	"fmt"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"
)

// handleCommandKey routes keystrokes to the command palette.
func (m *AppModel) handleCommandKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	input := m.commandInput.Value()
	switch v.String() {
	case "esc":
		m.commandMode = false
		return m, nil
	case "enter":
		m.commandMode = false
		return m.executeCommand(input)
	case "down", "ctrl+n":
		m.paletteIdx = clampCursor(m.paletteIdx+1, len(m.paletteMatches(input)))
		return m, nil
	case "up", "ctrl+p":
		m.paletteIdx = clampCursor(m.paletteIdx-1, len(m.paletteMatches(input)))
		return m, nil
	}
	var cmd tea.Cmd
	m.commandInput, cmd = m.commandInput.Update(v)
	m.paletteIdx = 0
	return m, cmd
}

// executeCommand runs a vim-style command, or else the highlighted palette
// entry:
//
//	:w [name]   save the current scope rules as a project
//	:e <name>   load a project's scope rules
//	:ls         list saved projects
//	:clear      clear the screen; :clear! / :wipe / :purge delete history
//	:q          quit
func (m *AppModel) executeCommand(input string) (tea.Model, tea.Cmd) {
	name, arg, _ := strings.Cut(strings.TrimSpace(input), " ")
	arg = strings.TrimSpace(arg)
	switch name {
	case "w":
		if arg == "" {
			arg = m.activeProject
		}
		if arg == "" {
			arg = "default"
		}
		m.saveProject(arg)
		return m, nil
	case "e":
		if arg == "" {
			m.toast = "Usage: :e <project>"
			return m, nil
		}
		m.loadProject(arg)
		return m, nil
	case "ls":
		m.listProjects()
		return m, nil
	case "clear":
		m.clearAllHistoryScreens()
		return m, nil
	case "clear!", "wipe", "purge":
		m.confirmWipe = true
		return m, nil
	case "q":
		return m.quit()
	}

	if ms := m.paletteMatches(input); len(ms) > 0 {
		c := ms[clampCursor(m.paletteIdx, len(ms))]
		if c.run == nil { // a ":" command, handled above by its full name
			return m.executeCommand(c.name)
		}
		return m, c.run(m)
	}
	m.toast = "Unknown command: " + name
	return m, nil
}

// paletteCmd is one palette entry. Entries without run are the ":" commands,
// listed so they can be discovered.
type paletteCmd struct {
	name string
	desc string
	run  func(m *AppModel) tea.Cmd
}

func (m *AppModel) paletteCommands() []paletteCmd {
	var cmds []paletteCmd
	for _, s := range workspaceSlots {
		cmds = append(cmds, paletteCmd{strings.ToLower(s.name), "Open workspace " + s.key + " " + s.name,
			func(m *AppModel) tea.Cmd { return m.openWorkspace(s.key) }})
	}
	return append(cmds,
		paletteCmd{"websockets", "Open WebSocket frames of every connection", func(m *AppModel) tea.Cmd { return m.openWebSockets("") }},
		paletteCmd{"fuzzer", "Open Fuzzer (try payloads in one position of a request)", func(m *AppModel) tea.Cmd { _, c := m.openFuzzer(); return c }},
		paletteCmd{"report", "Export the shown issues as HTML, Markdown, SARIF or JSON", (*AppModel).openReport},
		paletteCmd{"recon", "Open Recon (passive subdomain/endpoint discovery)", (*AppModel).openReconPane},
		paletteCmd{"sequencer", "Open Sequencer (token randomness)", func(m *AppModel) tea.Cmd { _, c := m.openSequencer(); return c }},
		paletteCmd{"match-replace", "Edit Match & Replace rules", func(m *AppModel) tea.Cmd { return m.openSettings(0) }},
		paletteCmd{"options", "Proxy & scanner options (HTTP/2, pass-through, upstream, response intercept)", func(m *AppModel) tea.Cmd { return m.openSettings(1) }},
		paletteCmd{"extensions", "Loaded Starlark extensions and their log", func(m *AppModel) tea.Cmd { return m.openSettings(2) }},
		paletteCmd{"toggle-intercept", "Toggle request interception (T)", (*AppModel).toggleIntercept},
		paletteCmd{"send-to", "Send selected flow to… (Ctrl+S)", (*AppModel).openSendTo},
		paletteCmd{"inspect", "Inspect selected flow (I)", func(m *AppModel) tea.Cmd {
			if s := m.focusedFlowSource(); s != nil {
				return m.openInspector(s.SelectedFlow())
			}
			return toast("Nothing selected")
		}},
		paletteCmd{"edit", "Edit selected request in $EDITOR (Ctrl+E)", (*AppModel).handleEditorKey},
		paletteCmd{"zoom", "Zoom focused pane (z)", func(m *AppModel) tea.Cmd { m.ws.ToggleZoom(); return nil }},
		paletteCmd{"help", "Keyboard reference (?)", func(m *AppModel) tea.Cmd { m.showHelp = true; return nil }},
		paletteCmd{"w", "Save scope as project — :w <name>", nil},
		paletteCmd{"e", "Load project — :e <name>", nil},
		paletteCmd{"ls", "List saved projects", nil},
		paletteCmd{"clear", "Clear the screen (history stays in the database)", nil},
		paletteCmd{"wipe", "Delete all stored history (asks first)", nil},
		paletteCmd{"q", "Quit", nil},
	)
}

// paletteMatches ranks commands for the typed text: exact name, then name
// prefix, then a substring of the name or description.
func (m *AppModel) paletteMatches(input string) []paletteCmd {
	word, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(input)), " ")
	all := m.paletteCommands()
	if word == "" {
		return all
	}
	rank := func(c paletteCmd) int {
		switch {
		case c.name == word:
			return 0
		case strings.HasPrefix(c.name, word):
			return 1
		case strings.Contains(c.name, word), strings.Contains(strings.ToLower(c.desc), word):
			return 2
		}
		return 3
	}
	var out []paletteCmd
	for _, c := range all {
		if rank(c) < 3 {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

func (m *AppModel) renderPalette() string {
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
