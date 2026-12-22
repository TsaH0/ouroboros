package tui

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEditorCommandParsesTheEnvironment(t *testing.T) {
	spaced := filepath.Join(t.TempDir(), "My Editor")
	if err := os.WriteFile(spaced, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	for ed, want := range map[string][]string{
		"":                            {"vi", "f"},
		"   ":                         {"vi", "f"},
		"code --wait":                 {"code", "--wait", "f"},
		`"/Apps/My App/ed" -w`:        {"/Apps/My App/ed", "-w", "f"},
		`'/Apps/My App/ed' --x="a b"`: {"/Apps/My App/ed", "--x=a b", "f"},
		`""`:                          {"vi", "f"},
		spaced:                        {spaced, "f"},
	} {
		t.Setenv("VISUAL", "")
		t.Setenv("EDITOR", ed)
		if got := editorCommand("f").Args; !slices.Equal(got, want) {
			t.Errorf("EDITOR=%q: %q, want %q", ed, got, want)
		}
	}
	t.Setenv("VISUAL", "  ")
	t.Setenv("EDITOR", "nano")
	if got := editorCommand("f").Args; got[0] != "nano" {
		t.Errorf("a blank VISUAL hides EDITOR: %q", got)
	}
}
