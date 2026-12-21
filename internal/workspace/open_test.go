package workspace

import (
	"testing"

	tea "charm.land/bubbletea/v2"
)

type sizedView struct {
	id   string
	w, h int
}

func (v *sizedView) ID() string                     { return v.id }
func (v *sizedView) Title() string                  { return v.id }
func (v *sizedView) HelpText() string               { return "" }
func (v *sizedView) View() string                   { return "" }
func (v *sizedView) Init() tea.Cmd                  { return nil }
func (v *sizedView) Update(tea.Msg) (View, tea.Cmd) { return v, nil }
func (v *sizedView) IsEditing() bool                { return false }
func (v *sizedView) Focus()                         {}
func (v *sizedView) Blur()                          {}
func (v *sizedView) Resize(w, h int)                { v.w, v.h = w, h }

func TestOpenPlacesPanesWhereTheyFit(t *testing.T) {
	for _, tc := range []struct {
		name          string
		width, height int
		kind          LayoutKind
		zoomed        bool
	}{
		{"wide terminal: side by side", 160, 50, LayoutHSplit, false},
		{"narrow but tall: stacked", 120, 40, LayoutVSplit, false},
		{"small: the new pane fills the screen", 80, 24, LayoutVSplit, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager()
			m.Resize(tc.width, tc.height)
			first, second := &sizedView{id: "a"}, &sizedView{id: "b"}
			m.AddPane(first)
			m.Open(second)
			if m.Layout().Kind != tc.kind || m.Zoomed() != tc.zoomed {
				t.Fatalf("kind=%v zoomed=%v, want %v and %v", m.Layout().Kind, m.Zoomed(), tc.kind, tc.zoomed)
			}
			if tc.zoomed && second.w != tc.width-2 {
				t.Fatalf("zoomed pane is %d wide, want %d", second.w, tc.width-2)
			}
			m.ClosePane("b")
			if m.Zoomed() || first.w != tc.width-2 {
				t.Fatalf("after closing: zoomed=%v width=%d, want the first pane back at full size", m.Zoomed(), first.w)
			}
		})
	}
}

func TestZoomFollowsFocus(t *testing.T) {
	m := NewManager()
	m.Resize(160, 50)
	a, b := &sizedView{id: "a"}, &sizedView{id: "b"}
	m.AddPane(a)
	m.Open(b)
	m.ToggleZoom()
	m.FocusPrev()
	if a.w != 158 || b.w >= 158 {
		t.Fatalf("a=%d b=%d, want only the focused pane at full width", a.w, b.w)
	}
	if got := m.paneAt(150, 5); got == nil || got.ID != "a" {
		t.Fatalf("mouse hit %v, want the zoomed pane", got)
	}
}
