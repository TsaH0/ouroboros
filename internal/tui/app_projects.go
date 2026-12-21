package tui

import (
	"fmt"
	"slices"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/project"
)

// projects opens the project store on first use. On failure the reason is
// shown and nil is returned.
func (m *AppModel) projects() *project.Store {
	if m.projectStore == nil {
		ps, err := project.NewStore("")
		if err != nil {
			m.toast = "✗ Projects: " + err.Error()
			return nil
		}
		m.projectStore = ps
	}
	return m.projectStore
}

// saveProject stores the current scope rules under name and reports whether
// that worked.
func (m *AppModel) saveProject(name string) bool {
	ps := m.projects()
	if ps == nil {
		return false
	}
	if m.scopeMgr == nil {
		m.toast = "✗ No scope to save"
		return false
	}
	if err := ps.Save(name, m.scopeMgr.Rules()); err != nil {
		m.toast = "✗ Project was not saved: " + err.Error()
		return false
	}
	m.activeProject = name
	m.toast = "✓ Saved project " + name
	return true
}

// loadProject replaces the scope rules with those of a saved project. If the
// project cannot be loaded, the current scope is kept.
func (m *AppModel) loadProject(name string) {
	ps := m.projects()
	if ps == nil || m.scopeMgr == nil {
		return
	}
	rules, err := ps.Load(name)
	if err == nil {
		err = m.scopeMgr.ReplaceRules(rules)
	}
	if err != nil {
		m.toast = "✗ Project was not loaded: " + err.Error()
		return
	}
	m.activeProject = name
	m.toast = fmt.Sprintf("✓ Loaded project %s (%d rules)", name, len(rules))
	m.refreshScopeViews()
}

// projectNames lists the saved projects; ok is false if that failed.
func (m *AppModel) projectNames() (names []string, ok bool) {
	ps := m.projects()
	if ps == nil {
		return nil, false
	}
	names, err := ps.List()
	if err != nil {
		m.toast = "✗ Projects: " + err.Error()
		return nil, false
	}
	return names, true
}

func (m *AppModel) listProjects() {
	names, ok := m.projectNames()
	switch {
	case !ok:
	case len(names) == 0:
		m.toast = "No saved projects yet (use :w <name>)"
	default:
		m.toast = "Projects: " + strings.Join(names, ", ")
	}
}

func (m *AppModel) openProjectPicker() tea.Cmd {
	names, ok := m.projectNames()
	if !ok {
		return nil
	}
	m.projectList = names
	m.projectCursor = max(0, slices.Index(names, m.activeProject))
	m.projectPicker = true
	return nil
}

func (m *AppModel) promptNewProject() tea.Cmd {
	m.creatingProject = true
	m.newProjectInput = newPrompt("project name")
	return textinput.Blink
}

func (m *AppModel) handleProjectPickerKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch v.String() {
	case "esc", "q", "P":
		m.projectPicker = false
	case "j", "down":
		m.projectCursor = clampCursor(m.projectCursor+1, len(m.projectList))
	case "k", "up":
		m.projectCursor = clampCursor(m.projectCursor-1, len(m.projectList))
	case "enter", "space":
		m.projectPicker = false
		if len(m.projectList) > 0 {
			m.loadProject(m.projectList[m.projectCursor])
		}
	case "n", "N":
		m.projectPicker = false
		return m, m.promptNewProject()
	}
	return m, nil
}

func (m *AppModel) handleNewProjectKey(v tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch v.String() {
	case "esc":
		m.creatingProject = false
		return m, nil
	case "enter":
		m.creatingProject = false
		name := strings.TrimSpace(m.newProjectInput.Value())
		if name != "" && m.saveProject(name) {
			// A new project starts with an empty screen; the database keeps
			// the earlier flows.
			m.clearAllHistoryScreens()
		}
		return m, nil
	}
	var cmd tea.Cmd
	m.newProjectInput, cmd = m.newProjectInput.Update(v)
	return m, cmd
}

func (m *AppModel) renderProjectPicker() string {
	var b strings.Builder
	b.WriteString("\n" + stTitle.Render("  Projects  ") + stMuted.Render(fmt.Sprintf("(%d saved)", len(m.projectList))) + "\n\n")
	if len(m.projectList) == 0 {
		b.WriteString(stMuted.Render("  No projects yet. Press n to create one.") + "\n")
	}
	for i, name := range m.projectList {
		line := "  " + name
		if i == m.projectCursor {
			line = stTitle.Render("▶ ") + stStrong.Render(name)
		}
		if name == m.activeProject {
			line += stOK.Render("  ● active")
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n" + stMuted.Render("  j/k: move  enter: open  n: new  esc: cancel"))
	return b.String()
}

func (m *AppModel) renderNewProjectPrompt() string {
	return "\n" + stTitle.Render("  New Project") + "\n\n" +
		"  Name: " + m.newProjectInput.View() + "\n\n" +
		stMuted.Render("  enter: save  esc: cancel")
}
