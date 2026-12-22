package tui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/fuzzer"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

// fuzzApp is an app with an engine, a target server, and one flow to it.
func fuzzApp(t *testing.T, named bool) (*AppModel, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Query().Get("id") == "3" {
			w.WriteHeader(http.StatusForbidden)
		}
		fmt.Fprint(w, "user page")
	}))
	t.Cleanup(srv.Close)
	st := store.NewMemoryStore()
	f := sampleFlow("f1", srv.URL+"/user?id=1&tab=home", 200, "user page")
	f.Scheme, f.Host = "http", strings.TrimPrefix(srv.URL, "http://")
	delete(f.Request.Headers, "Host")
	if err := st.SaveFlow(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(context.Background(), st, engine.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	if named {
		if _, err := eng.Scope.AddRuleInMemory(literalHostRule("127.0.0.1", scope.ActionInclude, 10)); err != nil {
			t.Fatal(err)
		}
	}
	app := NewAppModel(st, eng.Proxy, eng.Scope)
	app.SetEngine(eng)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	return app, &hits
}

func press(app *AppModel, keys ...string) {
	for _, k := range keys {
		_, cmd := app.Update(appKey(k))
		run(app, cmd)
	}
}

func finishAttack(t *testing.T, app *AppModel) {
	t.Helper()
	select {
	case <-app.fuzz.attack.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the attack does not end")
	}
	app.Update(fuzzTickMsg{})
}

func TestFuzzerFromHistoryToResults(t *testing.T) {
	app, hits := fuzzApp(t, true)
	run(app, app.sendToFuzzer(app.focusedFlowSource().SelectedFlow()))
	v, ok := focused(app).(*fuzzerView)
	if !ok {
		t.Fatalf("focused %T", focused(app))
	}
	if !strings.HasSuffix(v.edits().URL, "/user?id=§1§&tab=home") {
		t.Fatalf("the first value is not marked: %s", v.edits().URL)
	}
	press(app, "m")
	if !strings.HasSuffix(v.edits().URL, "/user?id=1&tab=§home§") {
		t.Fatalf("m did not move the mark: %s", v.edits().URL)
	}
	for range 20 { // around, back to the first value
		if strings.Contains(v.edits().URL, "§1§") {
			break
		}
		press(app, "m")
	}
	v.payloadsIn.SetValue("@range 1-5")
	v.rateIn.SetValue("500")

	press(app, "enter")
	if hits.Load() != 0 || v.confirm == nil || !strings.Contains(app.View().Content, "Send 5 requests to 127.0.0.1") {
		t.Fatalf("no confirmation: %v %q", v.err, v.confirmMsg)
	}
	press(app, "n")
	if hits.Load() != 0 || v.attack != nil {
		t.Fatal("n started it")
	}
	press(app, "enter")
	app.Update(appKey("y"))
	if !strings.Contains(app.renderTopBar(), "FUZZ") {
		t.Error("the top bar does not show the running attack")
	}
	finishAttack(t, app)
	if hits.Load() != 5+3 || v.status.State != fuzzer.Done || len(v.results) != 5 {
		t.Fatalf("%d hits, %+v", hits.Load(), v.status)
	}
	if strings.Contains(app.renderTopBar(), "FUZZ") {
		t.Error("the badge stays after the end")
	}

	press(app, "o")
	if r, _ := v.selected(); r.Payload != "3" {
		t.Fatalf("sorted by difference, %q is selected", r.Payload)
	}
	press(app, "d")
	if r, _ := v.selected(); len(v.rows) != 1 || r.Payload != "3" || r.Status != 403 {
		t.Fatalf("only the 403 differs: %d rows, %+v", len(v.rows), r)
	}
	if n, _ := v.eng.Store.ListFlows(context.Background()); len(n) != 1 {
		t.Fatalf("%d flows stored before saving", len(n))
	}
	press(app, "S", "S")
	flows, _ := v.eng.Store.ListFlows(context.Background())
	if len(flows) != 2 || flows[1].Source != model.SourceFuzzer || !strings.Contains(flows[1].Notes, "payload: 3") {
		t.Fatalf("saved %d flows", len(flows))
	}
	press(app, "enter")
	if _, ok := app.floating.(*detailView); !ok {
		t.Fatalf("enter opened %T", app.floating)
	}
	press(app, "q", "c")
	if _, ok := focused(app).(*comparerView); !ok {
		t.Fatalf("c opened %T", focused(app))
	}
}

func TestFuzzerRefusesHostsNobodyNamed(t *testing.T) {
	app, hits := fuzzApp(t, false)
	run(app, app.sendToFuzzer(app.focusedFlowSource().SelectedFlow()))
	v := focused(app).(*fuzzerView)
	v.payloadsIn.SetValue("1")
	press(app, "enter", "y")
	if v.attack != nil || hits.Load() != 0 || v.err == nil || !strings.Contains(v.err.Error(), "Scope (9)") {
		t.Fatalf("err %v, %d requests", v.err, hits.Load())
	}
}

func TestFuzzerKeepsRunningWithoutItsPane(t *testing.T) {
	app, _ := fuzzApp(t, true)
	run(app, app.sendToFuzzer(app.focusedFlowSource().SelectedFlow()))
	v := focused(app).(*fuzzerView)
	v.payloadsIn.SetValue("@range 1-900")
	v.rateIn.SetValue("50")
	press(app, "enter")
	app.Update(appKey("y"))
	if err := v.load(sampleFlow("x", "https://other.test/?a=1", 200, "")); err == nil {
		t.Error("a new request replaced the one being sent")
	}
	press(app, "space")
	if v.status.State != fuzzer.Paused || !strings.Contains(app.renderTopBar(), "FUZZ PAUSED") {
		t.Fatalf("state %s", v.status.State)
	}
	press(app, "space")
	app.ws.CloseFocused()
	if app.findView(is[*fuzzerView]) != nil || !v.running() {
		t.Fatal("closing the pane must only hide it")
	}
	if _, cmd := app.Update(fuzzTickMsg{}); cmd == nil {
		t.Fatal("results are no longer fetched")
	}
	openFromPalette(app, "fuzzer")
	if focused(app) != any(v) {
		t.Fatal("reopening lost the attack")
	}
	press(app, "x")
	if v.status.State != fuzzer.Stopped {
		t.Fatalf("state %s", v.status.State)
	}
}

func TestFuzzerEditingOwnsTheKeys(t *testing.T) {
	app, _ := fuzzApp(t, true)
	run(app, app.sendToFuzzer(app.focusedFlowSource().SelectedFlow()))
	v := focused(app).(*fuzzerView)
	for _, k := range []string{"i", "q", "1", "?", "T"} { // payloads have the focus
		app.Update(appKey(k))
	}
	if got := v.payloadsIn.Value(); got != "q1?T" {
		t.Fatalf("payloads %q", got)
	}
	app.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEscape}))
	press(app, "M")
	if strings.Contains(v.edits().URL, "§") {
		t.Fatal("M left the mark")
	}
	v.focusIdx = fieldURL
	app.Update(appKey("i"))
	app.Update(ctrlKey('t'))
	if strings.Count(v.edits().URL, "§") != 1 {
		t.Fatalf("ctrl+t did not type the mark: %s", v.edits().URL)
	}
}

func TestFuzzerFitsItsPane(t *testing.T) {
	app, _ := fuzzApp(t, true)
	run(app, app.sendToFuzzer(app.focusedFlowSource().SelectedFlow()))
	v := focused(app).(*fuzzerView)
	v.payloadsIn.SetValue("1\n3\n\x1b[31mlong " + strings.Repeat("wide 界", 60) + "\ta")
	v.rateIn.SetValue("500")
	check := func(what string) {
		t.Helper()
		for _, size := range [][2]int{{160, 45}, {100, 24}, {78, 24}, {60, 20}} {
			v.Resize(size[0], size[1])
			out := v.View()
			if h, w := lipgloss.Height(out), lipgloss.Width(out); h > size[1] || w > size[0] {
				t.Errorf("%s at %v is %dx%d", what, size, w, h)
			}
			if strings.Contains(out, "\x1b[31mlong") {
				t.Errorf("%s: a payload reached the terminal unescaped", what)
			}
		}
	}
	check("setup")
	v.Resize(150, 40)
	press(app, "enter")
	check("confirmation")
	app.Update(appKey("y"))
	check("empty results")
	finishAttack(t, app)
	check("results")
	if len(v.results) != 3 {
		t.Fatalf("%d results", len(v.results))
	}
}

func TestFuzzerTakesUnsentRepeaterEdits(t *testing.T) {
	app, _ := fuzzApp(t, true)
	sent := app.focusedFlowSource().SelectedFlow()
	run(app, app.sendToRepeater(sent))
	tab := app.repeaterTabs.tab()
	tab.hist, tab.histIdx = []repHist{{flow: sent}}, 0
	tab.m.urlIn.SetValue("http://127.0.0.1/edited?q=7")
	app.Update(ctrlKey('s'))
	press(app, "f")
	v, ok := focused(app).(*fuzzerView)
	if !ok || v.edits().URL != "http://127.0.0.1/edited?q=§7§" {
		t.Fatalf("focused %T, URL %q", focused(app), app.fuzz.edits().URL)
	}
}
