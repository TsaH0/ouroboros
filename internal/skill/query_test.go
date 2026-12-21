package skill

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/store"
)

// Bodies moved to a compressed table in schema v3 and every command that read
// them failed. Run them all against a database written by the current store.
func TestQueryScriptReadsTheCurrentSchema(t *testing.T) {
	for _, tool := range []string{"bash", "sqlite3", "python3", "zstd"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "o.db")
	st, err := store.NewSQLiteStore(db)
	if err != nil {
		t.Fatal(err)
	}
	pad := strings.Repeat("padding ", 100) // long enough to be compressed
	flow := func(id, body, answer string) *model.Flow {
		return &model.Flow{
			ID: id, StartTime: time.Now(), Scheme: "https", Host: "api.test", State: model.FlowCompleted,
			Request:  &model.Message{Method: "POST", URL: "https://api.test/v1", Body: []byte(body)},
			Response: &model.Message{StatusCode: 500, Body: []byte(answer)},
		}
	}
	for _, f := range []*model.Flow{
		flow("FLOWSMALL", "q=<script>1", "tiny answer"),
		flow("FLOWLARGE", "name=grüße "+pad, "stack trace "+pad),
	} {
		if err := st.SaveFlow(context.Background(), f); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Install(filepath.Join(dir, "skill")); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		args      string
		want, not string
	}{
		{"overview", "Total Flows Captured: 2", ""},
		{"body FLOWSMALL resp", "tiny answer", ""},
		{"body FLOWLARGE req", "name=grüße padding", ""},
		{"flow FLOWLARGE", "stack trace padding", ""},
		{"curl FLOWLARGE", "name=grüße padding", ""},
		{"diff FLOWSMALL FLOWLARGE", "stack trace padding", ""},
		{"filter --search grüße", "FLOWLARGE", "FLOWSMALL"},
		{"triage", "Injection / Attack Signatures", ""},
		{"triage-injections", "XSS_PATTERN", "FLOWLARGE"},
		{"triage-errors", "stack trace padding", ""},
	} {
		cmd := exec.Command("bash", append([]string{filepath.Join(dir, "skill", "scripts", "query.sh")}, strings.Fields(tc.args)...)...)
		cmd.Env = append(os.Environ(), "OUROBOROS_DB="+db)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%s: %v\n%s", tc.args, err, out)
			continue
		}
		if !strings.Contains(string(out), tc.want) {
			t.Errorf("%s: no %q in\n%.400s", tc.args, tc.want, out)
		}
		if tc.not != "" && strings.Contains(string(out), tc.not) {
			t.Errorf("%s: unexpected %q in\n%.400s", tc.args, tc.not, out)
		}
	}
}
