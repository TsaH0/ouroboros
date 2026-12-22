package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/store"
)

func issuesApp(t *testing.T) (*AppModel, *issuesView) {
	t.Helper()
	app := toolApp(t, sampleFlow("f1", "https://shop.test/a", 200, "hello"))
	for i, f := range []model.Finding{
		{ID: "low", CheckID: "cookie-flags:sid", Title: "Cookie sid without HttpOnly", Severity: model.SeverityLow, Host: "shop.test", URL: "https://shop.test/a", FlowIDs: []string{"gone", "f1"}},
		{ID: "crit", CheckID: "mine", Title: "Very bad", Severity: model.SeverityCritical, Host: "api.shop.test", URL: "https://api.shop.test/x?token=topsecret"},
		{ID: "info", CheckID: "version-disclosure", Title: "Version", Severity: model.SeverityInfo, Host: "other.test", URL: "https://other.test/", Evidence: "nginx/1.18"},
	} {
		f.CreatedAt = time.Unix(int64(i), 0)
		if _, err := app.store.SaveFinding(context.Background(), &f); err != nil {
			t.Fatal(err)
		}
	}
	run(app, app.openIssues())
	return app, focused(app).(*issuesView)
}

func ids(v *issuesView) string {
	var out []string
	for _, f := range v.findings {
		out = append(out, f.ID)
	}
	return strings.Join(out, " ")
}

func TestIssueFilters(t *testing.T) {
	app, v := issuesApp(t)
	for filter, want := range map[string]string{
		"": "crit low info", "host:shop": "crit low", "HTTPONLY": "low", "nginx": "info", "host:shop bad": "crit",
		"status:open": "crit low info", "status:fp": "", "host:": "crit low info",
	} {
		v.filter.in.SetValue(filter)
		v.apply()
		if got := ids(v); got != want {
			t.Errorf("%q shows %q, want %q", filter, got, want)
		}
	}
	v.filter.in.SetValue("status:bogus")
	v.apply()
	if v.qErr == nil || !strings.Contains(v.View(), "bogus") {
		t.Error("a wrong status is not reported")
	}
	v.filter.in.SetValue("")
	press(app, "s", "s", "s", "s")
	if got := ids(v); got != "crit" {
		t.Errorf("severity critical shows %q", got)
	}
}

func TestTriageHitsTheSelectedIssue(t *testing.T) {
	app, v := issuesApp(t)
	press(app, "j") // low
	// A worse finding arrives and is listed above.
	_, _ = app.store.SaveFinding(context.Background(), &model.Finding{ID: "new", CheckID: "n", Title: "New", Severity: model.SeverityHigh, Host: "h"})
	v.Update(msg.FindingRaised{})
	v.Update(toolTickMsg{})
	press(app, "x")
	fs, _ := app.store.ListFindings(context.Background(), store.FindingFilter{Status: model.FindingFalsePositive})
	if len(fs) != 1 || fs[0].ID != "low" {
		t.Fatalf("marked %v", fs)
	}
}

func TestIssueNotes(t *testing.T) {
	app, v := issuesApp(t)
	press(app, "j", "n")
	for _, r := range "q1 N" { // all of these are shortcuts elsewhere
		app.Update(appKey(string(r)))
	}
	press(app, "enter")
	if f := v.selected(); f.ID != "low" || f.Notes != "q1 N" || f.Status != model.FindingOpen {
		t.Fatalf("%+v", f)
	}
	if !strings.Contains(v.View(), "q1 N") {
		t.Error("the note is not shown")
	}
	press(app, "n", "z")
	app.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEscape}))
	if v.IsEditing() || v.selected().Notes != "q1 N" {
		t.Error("esc must discard the change")
	}
}

func TestEnterOpensTheFlowOfAnIssue(t *testing.T) {
	app, _ := issuesApp(t)
	press(app, "enter") // the critical one has no flow
	if app.floating != nil {
		t.Fatal("opened something")
	}
	press(app, "j", "enter")
	d, ok := app.floating.(*detailView)
	if !ok || d.flow.ID != "f1" {
		t.Fatalf("opened %T", app.floating)
	}
}

func TestExportShownIssues(t *testing.T) {
	app, v := issuesApp(t)
	v.filter.in.SetValue("host:shop")
	v.apply()
	path := filepath.Join(t.TempDir(), "r.txt")
	press(app, "e")
	v.prompt.SetValue(path)
	press(app, "enter")
	if !v.export {
		t.Fatal("an unknown format must keep the prompt open")
	}
	path = strings.TrimSuffix(path, "txt") + "md"
	v.prompt.SetValue(path)
	press(app, "enter")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if !strings.Contains(out, "Very bad") || strings.Contains(out, "Version") || strings.Contains(out, "topsecret") {
		t.Errorf("report:\n%s", out)
	}
	press(app, "e")
	v.prompt.SetValue(path)
	press(app, "enter")
	if !v.export {
		t.Error("an existing file was replaced")
	}
	app.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEscape}))
	openFromPalette(app, "report")
	if !v.export {
		t.Error(":report does not ask for a file")
	}
}

func TestIssuesFitTheirPane(t *testing.T) {
	app, v := issuesApp(t)
	_, _ = app.store.SaveFinding(context.Background(), &model.Finding{ID: "long", CheckID: "l", Title: strings.Repeat("wide 界", 40) + "\nsecond", Severity: model.SeverityCritical,
		Host: "h", Evidence: strings.Repeat("evidence ", 80), Detail: strings.Repeat("detail ", 80), Notes: "a\nb"})
	v.reload()
	v.cursor = 0
	for _, prepare := range []func(){func() {}, func() { press(app, "e") }, func() { v.export = false; press(app, "n") }, func() { v.noteFor = ""; v.filter.editing = true }} {
		prepare()
		for _, size := range [][2]int{{160, 45}, {80, 24}, {50, 12}} {
			v.Resize(size[0], size[1])
			out := v.View()
			if h, w := lipgloss.Height(out), lipgloss.Width(out); h > size[1] || w > size[0] {
				t.Errorf("%v: %dx%d", size, w, h)
			}
		}
	}
}
