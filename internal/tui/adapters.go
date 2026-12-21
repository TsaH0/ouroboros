package tui

import (
	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/workspace"
)

// reconView wraps a ReconModel as a workspace.View.
type reconView struct {
	*ReconModel
	id string
}

func (v *reconView) ID() string {
	if v.id != "" {
		return v.id
	}
	return "recon-" + v.target.Value()
}
func (v *reconView) Title() string { return "Recon" }
func (v *reconView) View() string  { return v.ReconModel.View().Content }
func (v *reconView) HelpText() string {
	return "enter: run / new target  tab/S-tab: tabs  q: back"
}
func (v *reconView) IsEditing() bool {
	return v.ReconModel.summary == nil && !v.ReconModel.loading // typing a target, or answering y/n
}
func (v *reconView) Focus() {}
func (v *reconView) Blur()  {}
func (v *reconView) Resize(w, h int) {
	v.ReconModel.width = w
	v.ReconModel.height = h
	v.ReconModel.target.SetWidth(max(20, w-4))
	v.ReconModel.viewport.SetWidth(max(20, w-2))
	v.ReconModel.viewport.SetHeight(max(3, h-6))
}
func (v *reconView) Update(mgs tea.Msg) (workspace.View, tea.Cmd) {
	updated, cmd := v.ReconModel.Update(mgs)
	return &reconView{ReconModel: &updated, id: v.id}, cmd
}

// repeaterView wraps a RepeaterModel as a workspace.View.
type repeaterView struct {
	*RepeaterModel
	id string
}

func (v *repeaterView) ID() string {
	if v.id != "" {
		return v.id
	}
	return "repeater-" + v.flow.ID
}
func (v *repeaterView) Title() string { return "Repeater" }
func (v *repeaterView) View() string  { return v.RepeaterModel.View().Content }
func (v *repeaterView) HelpText() string {
	return "s/enter: send  i: edit  j/k: navigate  q: back"
}
func (v *repeaterView) IsEditing() bool {
	return v.RepeaterModel.editing || v.RepeaterModel.scopeBlocked
}
func (v *repeaterView) Focus() {}
func (v *repeaterView) Blur()  {}
func (v *repeaterView) Resize(w, h int) {
	v.RepeaterModel.width = w
	v.RepeaterModel.height = h
}
func (v *repeaterView) Update(mgs tea.Msg) (workspace.View, tea.Cmd) {
	// Results are broadcast to every repeater; each keeps only its own.
	switch r := mgs.(type) {
	case repeaterResultMsg:
		if r.origin != v.ID() {
			return v, nil
		}
	case repeaterScopeBlockMsg:
		if r.origin != v.ID() {
			return v, nil
		}
	}
	updated, cmd := v.RepeaterModel.Update(mgs)
	return &repeaterView{RepeaterModel: &updated, id: v.id}, stampRepeaterOrigin(cmd, v.ID())
}

// stampRepeaterOrigin tags a send produced by cmd with the sending view's ID
// so the AppModel can route the result back to that view.
func stampRepeaterOrigin(cmd tea.Cmd, origin string) tea.Cmd {
	if cmd == nil {
		return nil
	}
	return func() tea.Msg {
		msg := cmd()
		if send, ok := msg.(repeaterSendMsg); ok {
			send.origin = origin
			return send
		}
		return msg
	}
}

// scopeView wraps a ScopeModel as a workspace.View.
type scopeView struct {
	*ScopeModel
	id string
}

func (v *scopeView) ID() string {
	if v.id != "" {
		return v.id
	}
	return "scope"
}
func (v *scopeView) Title() string { return "Scope" }

// OwnsKey keeps Scope's "I" (import all hosts) from opening the Inspector.
func (v *scopeView) OwnsKey(k string) bool { return k == "I" }
func (v *scopeView) View() string          { return v.ScopeModel.View().Content }
func (v *scopeView) HelpText() string {
	if v.ScopeModel.presetFocus {
		return "tab: rules  n: new preset  enter: activate  d: delete  q: back"
	}
	return "tab: presets  a: add rule  d: del  space: toggle  /: search  i: import  I: import all  q: back"
}
func (v *scopeView) IsEditing() bool {
	return v.ScopeModel.adding || v.ScopeModel.searching || v.ScopeModel.addingPreset
}
func (v *scopeView) Focus()          {}
func (v *scopeView) Blur()           {}
func (v *scopeView) Resize(w, h int) { v.ScopeModel.resize(w, h) }
func (v *scopeView) Update(mgs tea.Msg) (workspace.View, tea.Cmd) {
	updated, cmd := v.ScopeModel.Update(mgs)
	return &scopeView{ScopeModel: &updated, id: v.id}, cmd
}

// detailView wraps a DetailModel as a workspace.View.
type detailView struct {
	*DetailModel
	id string
}

func (v *detailView) ID() string {
	if v.id != "" {
		return v.id
	}
	return "detail-" + v.flow.ID
}
func (v *detailView) Title() string { return "Detail" }
func (v *detailView) View() string  { return v.DetailModel.View().Content }
func (v *detailView) Focus()        {}
func (v *detailView) HelpText() string {
	if v.DetailModel.editing {
		return "tab/shift+tab: field  f5/ctrl+j: forward edited  esc: normal mode"
	}
	return "f: forward  d: drop  e: edit  m: view mode  r: repeater  q: back"
}

// IsEditing reports insert mode, so global shortcuts don't steal keystrokes.
func (v *detailView) IsEditing() bool { return v.DetailModel.editing }
func (v *detailView) Blur()           {}
func (v *detailView) Resize(w, h int) {
	v.DetailModel.width = w
	v.DetailModel.height = h
	v.DetailModel.viewport.SetWidth(max(20, w-2))
	v.DetailModel.viewport.SetHeight(max(3, h-4))
}
func (v *detailView) Update(mgs tea.Msg) (workspace.View, tea.Cmd) {
	updated, cmd := v.DetailModel.Update(mgs)
	return &detailView{DetailModel: &updated, id: v.id}, cmd
}

// Compile-time interface checks.
var (
	_ workspace.View = (*reconView)(nil)
	_ workspace.View = (*repeaterView)(nil)
	_ workspace.View = (*scopeView)(nil)
	_ workspace.View = (*detailView)(nil)
	_ workspace.View = (*HistoryModel)(nil)
)
