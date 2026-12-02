package skill

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// The installed skill must contain the script at the path SKILL.md and the
// README tell agents to run.
func TestInstallPlacesQueryScriptUnderScripts(t *testing.T) {
	dir := t.TempDir()
	if err := Install(dir); err != nil {
		t.Fatalf("Install: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "scripts", "query.sh"))
	if err != nil {
		t.Fatalf("scripts/query.sh missing after install: %v", err)
	}
	if info.Mode().Perm()&0100 == 0 {
		t.Fatalf("scripts/query.sh mode = %v, want owner-executable", info.Mode().Perm())
	}
}

// The embedded copy and the repository copy of the skill must not drift:
// same files, same paths, same bytes.
func TestInstalledSkillMatchesRepositorySkill(t *testing.T) {
	repoSkill := filepath.Join("..", "..", "skills", "ouroboros-advisor")
	dir := t.TempDir()
	if err := Install(dir); err != nil {
		t.Fatalf("Install: %v", err)
	}

	collect := func(root string) map[string][]byte {
		files := map[string][]byte{}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			data, err := os.ReadFile(path)
			files[filepath.ToSlash(rel)] = data
			return err
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
		return files
	}
	want, got := collect(repoSkill), collect(dir)

	for path, data := range want {
		g, ok := got[path]
		if !ok {
			t.Errorf("installed skill is missing %s", path)
			continue
		}
		if !bytes.Equal(g, data) {
			t.Errorf("installed %s differs from skills/ouroboros-advisor/%s", path, path)
		}
	}
	for path := range got {
		if _, ok := want[path]; !ok {
			t.Errorf("installed skill has extra file %s not in skills/ouroboros-advisor", path)
		}
	}
}
