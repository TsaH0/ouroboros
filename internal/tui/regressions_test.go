package tui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

func sqliteStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	st, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "o.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// ------------------------------------------------------- Intercept editor --

// pausedApp is an app with one paused request open in the floating editor.
func pausedApp(t *testing.T, flow *model.Flow, sc *scope.Manager) (*AppModel, *fakeIntercepts) {
	t.Helper()
	app := NewAppModel(store.NewMemoryStore(), nil, sc)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	fake := &fakeIntercepts{pending: map[string]bool{flow.ID: true}}
	app.proxy = fake
	app.ensureInterceptModel()
	app.interceptModel.AddFlow(flow)
	d := NewDetailModel(flow, 120, 40)
	app.openFloating(&detailView{DetailModel: &d, id: "detail-float"})
	return app, fake
}

func (m *AppModel) pressAndDeliver(k tea.KeyPressMsg) {
	if _, cmd := m.Update(k); cmd != nil {
		_, cmd = m.Update(cmd())
		if cmd != nil {
			m.Update(cmd())
		}
	}
}

// Forwarding used to send the text widgets' contents, which cannot hold
// binary data: an untouched upload was corrupted.
func TestForwardLeavesUntouchedBinaryBodyAlone(t *testing.T) {
	flow := pausedFlow("f1")
	flow.Request.Body = []byte("\x89PNG\r\n\x00\xff\tdata")
	app, fake := pausedApp(t, flow, nil)
	app.floating.(*detailView).urlIn.SetValue("https://example.test/changed")

	app.pressAndDeliver(testKey("f"))
	if len(fake.forwarded) != 1 {
		t.Fatalf("forwarded %d flows, want 1", len(fake.forwarded))
	}
	e := fake.forwarded[0].Edited
	if e == nil || e.URL != "https://example.test/changed" {
		t.Fatalf("edited = %+v, want the new URL", e)
	}
	if e.Body != nil || e.Headers != nil || e.Method != "" {
		t.Fatalf("untouched fields were sent as edits: %+v", e)
	}
}

func TestBinaryBodyIsLockedInTheTextEditor(t *testing.T) {
	e := newRequestEditor(&model.Message{Body: []byte("a\x00b")}, false)
	e.focusIdx = fieldBody
	e.focusField()
	e.updateField(tea.KeyPressMsg(tea.Key{Text: "x", Code: 'x'}))
	if got := string(e.body()); got != "a\x00b" {
		t.Fatalf("body = %q, want it unchanged", got)
	}
	if !strings.Contains(e.fieldLabel(fieldBody), "read-only") {
		t.Fatal("the label does not say why typing has no effect")
	}
}

func TestOutOfScopeURLEditKeepsTheFlowPaused(t *testing.T) {
	app, fake := pausedApp(t, pausedFlow("f1"), scopeWithHost(nil, "example.test"))
	app.floating.(*detailView).urlIn.SetValue("https://other.test/")

	app.pressAndDeliver(testKey("f"))
	if len(fake.forwarded) != 0 || app.interceptModel.Len() != 1 || app.floating == nil {
		t.Fatalf("forwarded=%d queued=%d floating=%v; want the flow still paused and open",
			len(fake.forwarded), app.interceptModel.Len(), app.floating)
	}
	if !strings.Contains(app.toast, "scope") {
		t.Fatalf("toast = %q, want the reason", app.toast)
	}
}

func TestTruncatedBodyCannotBeReplaced(t *testing.T) {
	flow := pausedFlow("f1")
	flow.Request.Body = []byte("prefix")
	flow.AddTag(model.TagRequestTruncated)
	if _, err := interceptEdits(flow, repeater.Edits{Method: "GET", Body: []byte("prefix+")}, nil); err == nil {
		t.Fatal("replacing a partly captured body would cut the upload short")
	}
	e, err := interceptEdits(flow, repeater.Edits{Method: "PUT", Body: []byte("prefix")}, nil)
	if err != nil || e.Body != nil || e.Method != "PUT" {
		t.Fatalf("edits = %+v, %v; want only the method", e, err)
	}
}

type brokenStore struct{ *store.MemoryStore }

func (brokenStore) GetFlow(context.Context, string) (*model.Flow, error) {
	return nil, errors.New("disk I/O error")
}
func (brokenStore) ClearFlows(context.Context) error { return errors.New("database is locked") }

// A paused flow that could not be loaded was dropped from the UI, leaving the
// client hanging with nothing to act on.
func TestPausedFlowStaysReachableWhenItCannotBeLoaded(t *testing.T) {
	app := NewAppModel(brokenStore{store.NewMemoryStore()}, nil, nil)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	fake := &fakeIntercepts{pending: map[string]bool{"f1": true}}
	app.proxy = fake
	app.Update(msg.InterceptionRequired{FlowID: "f1"})
	if app.interceptModel.Len() != 1 {
		t.Fatal("paused flow missing from the queue")
	}
	app.Update(testKey("d"))
	if len(fake.dropped) != 1 {
		t.Fatal("the flow could not be dropped")
	}
}

func TestFinishedFlowLeavesTheInterceptQueue(t *testing.T) {
	flow := pausedFlow("f1")
	app, _ := pausedApp(t, flow, nil)
	app.Update(msg.FlowCompleted{Flow: &model.Flow{ID: "f1", State: model.FlowFailed}})
	if app.interceptModel.Len() != 0 {
		t.Fatal("a flow that timed out is still listed as paused")
	}
}

// ---------------------------------------------------------------- History --

// History used to keep every body in memory: 5000 flows of up to 20 MiB each.
func TestHistoryKeepsBodiesOutOfMemory(t *testing.T) {
	st := sqliteStore(t)
	h := NewHistoryModel(st, nil, 160, 40)
	for i := range 3 {
		f := sampleFlow(fmt.Sprintf("0%d", i), "https://shop.test/a", 200, strings.Repeat("x", 1000))
		if err := st.SaveFlow(context.Background(), f); err != nil {
			t.Fatal(err)
		}
		h.Update(msg.FlowCompleted{Flow: f})
	}
	for _, f := range h.allFlows {
		if !f.Partial || f.Response != nil && len(f.Response.Body) > 0 {
			t.Fatalf("flow %s is held with its body", f.ID)
		}
	}
	if !strings.Contains(strings.Join(h.rows[0], " "), "1000B") {
		t.Fatalf("row %v lost the response size", h.rows[0])
	}
	if f := h.SelectedFlow(); f == nil || f.Partial || len(f.Response.Body) != 1000 {
		t.Fatal("selecting a flow must load its body")
	}
}

func TestHistoryFullTextSearchUsesTheStore(t *testing.T) {
	st := sqliteStore(t)
	for id, body := range map[string]string{"01": "the secret-token is here", "02": "nothing"} {
		if err := st.SaveFlow(context.Background(), sampleFlow(id, "https://shop.test/"+id, 200, body)); err != nil {
			t.Fatal(err)
		}
	}
	h := NewHistoryModel(st, nil, 160, 40)
	h.Update(testKey("/"))
	for _, r := range `body~"secret-token"` {
		h.Update(tea.KeyPressMsg(tea.Key{Text: string(r), Code: r}))
	}
	_, cmd := h.Update(testKey("enter"))
	if cmd == nil {
		t.Fatal("enter did not start the search")
	}
	// A flow that finishes while the search runs must not be missed.
	live := sampleFlow("03", "https://shop.test/03", 200, "another secret-token")
	h.Update(msg.FlowCompleted{Flow: live})
	h.Update(cmd())
	if len(h.visible) != 2 || h.visible[0].ID != "01" || h.visible[1].ID != "03" {
		t.Fatalf("visible = %d flows, want 01 and 03", len(h.visible))
	}
}

func TestHistoryUpdatesFlowInPlace(t *testing.T) {
	h := NewHistoryModel(store.NewMemoryStore(), nil, 160, 40)
	f := sampleFlow("01", "https://shop.test/", 200, "a")
	h.Update(msg.FlowCompleted{Flow: f})
	h.Update(msg.FlowCompleted{Flow: f})
	if len(h.rows) != 1 {
		t.Fatalf("%d rows for one flow", len(h.rows))
	}
}

func TestSelectionSurvivesFiltering(t *testing.T) {
	h := NewHistoryModel(store.NewMemoryStore(), nil, 160, 40)
	for i := range 5 {
		h.Update(msg.FlowCompleted{Flow: sampleFlow(fmt.Sprintf("0%d", i), fmt.Sprintf("https://h%d.test/", i), 200, "")})
	}
	h.table.SetCursor(3)
	h.SelectedFlow()
	h.searchQuery = "h3"
	h.applyFilter()
	h.searchQuery = ""
	h.applyFilter()
	if got := h.SelectedFlow().ID; got != "03" {
		t.Fatalf("selected %s, want 03", got)
	}
}

// ------------------------------------------------------------------- Wipe --

func TestWipeAlsoClearsSitemapAndLogger(t *testing.T) {
	st := store.NewMemoryStore()
	if err := st.SaveFlow(context.Background(), sampleFlow("01", "https://shop.test/a", 200, "x")); err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(context.Background(), st, engine.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	app := NewAppModel(st, nil, e.Scope)
	app.SetEngine(e)
	if err := app.wipeAllHistory(); err != nil {
		t.Fatal(err)
	}
	if e.Logger.Len() != 0 || len(e.Sitemap.Flatten(nil, "")) != 0 {
		t.Fatal("wiped flows are still listed in Target or Logger")
	}
}

func TestFailedWipeIsReportedAndKeepsTheScreen(t *testing.T) {
	st := brokenStore{store.NewMemoryStore()}
	_ = st.SaveFlow(context.Background(), sampleFlow("01", "https://shop.test/a", 200, "x"))
	app := NewAppModel(st, nil, nil)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	app.Update(testKey("D"))
	app.pressAndDeliver(testKey("y"))
	if !strings.Contains(app.toast, "database is locked") {
		t.Fatalf("toast = %q, want the error", app.toast)
	}
	if h := app.focusedView().(*HistoryModel); len(h.rows) != 1 {
		t.Fatal("the screen was cleared although nothing was deleted")
	}
}

// ------------------------------------------------------------------ Recon --

// Recon results lived only in the pane, so list_recon was always empty.
func TestReconRunIsStored(t *testing.T) {
	st := sqliteStore(t)
	e, err := engine.New(context.Background(), st, engine.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	providers := []recon.ProviderMetadata{{Provider: instantProvider{name: "p1"}, Role: recon.RoleDiscovery}}
	app := NewAppModel(st, nil, e.Scope)
	app.SetEngine(e)
	app.SetReconEngine(recon.NewEngine(recon.NewCache(), nil, providers))
	app.reconProgressListening = true // only the run itself is under test
	res, ok := app.runRecon("a.example")().(reconResultMsg)
	if !ok || res.err != nil || res.saveErr != nil {
		t.Fatalf("recon result = %+v", res)
	}
	runs, err := st.ListRecon(context.Background())
	if err != nil || len(runs) != 1 || runs[0].Target != "a.example" {
		t.Fatalf("stored runs = %+v, %v; want the finished one", runs, err)
	}
}

// ------------------------------------------------------------------ Scope --

func TestScopePaneImportsHosts(t *testing.T) {
	st := store.NewMemoryStore()
	for id, u := range map[string]string{"01": "https://a.test:8443/", "02": "https://b.test/", "03": "https://b.test/x"} {
		f := sampleFlow(id, u, 200, "")
		f.Host = strings.Split(u, "/")[2]
		if err := st.SaveFlow(context.Background(), f); err != nil {
			t.Fatal(err)
		}
	}
	sc := scope.NewManager(nil)
	m := NewScopeModel(sc, st, 120, 40)
	m, _ = m.Update(testKey("i"))
	if m.err != "" || len(sc.Rules()) != 1 || sc.HostStatus("b.test") != model.ScopeInScope {
		t.Fatalf("i: err=%q rules=%+v, want the newest host in scope", m.err, sc.Rules())
	}
	m, _ = m.Update(testKey("I"))
	m, _ = m.Update(testKey("I"))
	if m.err != "" || len(sc.Rules()) != 2 || sc.HostStatus("a.test") != model.ScopeInScope {
		t.Fatalf("I: err=%q rules=%+v, want each host once", m.err, sc.Rules())
	}
}

// Rules were looked up by pattern, so deleting one of two rules with the same
// pattern could delete the other.
func TestScopeDeleteActsOnTheSelectedRule(t *testing.T) {
	sc := scope.NewManager(nil)
	for _, r := range []scope.Rule{literalHostRule("x.test", scope.ActionInclude, 1), literalHostRule("x.test", scope.ActionExclude, 100)} {
		if _, err := sc.AddRuleInMemory(r); err != nil {
			t.Fatal(err)
		}
	}
	m := NewScopeModel(sc, nil, 120, 40)
	m, _ = m.Update(testKey("j")) // sorted by priority: the include is second
	m.Update(testKey("d"))
	rules := sc.Rules()
	if len(rules) != 1 || rules[0].Action != scope.ActionExclude {
		t.Fatalf("rules = %+v, want the exclusion kept", rules)
	}
}

// ------------------------------------------------------ Viewer, WebSockets --

func TestViewerModes(t *testing.T) {
	f := sampleFlow("01", "https://shop.test/a?user=42", 200, `{"a":1}`)
	d := NewDetailModel(f, 160, 60)
	for _, want := range []string{"\"a\": 1", `{"a":1}`, "── Response ──", "Query parameters", "0000: "} {
		if out := renderFlow(f, d.part, d.mode); !strings.Contains(out, want) {
			t.Errorf("mode %s does not show %q:\n%s", viewModeNames[d.mode], want, out)
		}
		d, _ = d.Update(testKey("m"))
	}
	if d.mode != viewPretty {
		t.Fatalf("mode after a full cycle = %v", d.mode)
	}
	if out := renderFlow(f, partBoth, viewHeaders); strings.Contains(out, `"a"`) {
		t.Error("Headers mode shows the body")
	}
}

func TestClippedUTF8IsNotShownAsBinary(t *testing.T) {
	body := []byte(strings.Repeat("é", previewBodyLimit)) // the limit splits a character
	if out := renderBody(append([]byte("a"), body...), nil, "Body", previewBody); strings.Contains(out, "binary") {
		t.Fatal("clipped text was treated as binary")
	}
}

func TestWebSocketViewerLoadsFollowsAndFilters(t *testing.T) {
	st := store.NewMemoryStore()
	frame := func(id, conn, payload string) *model.WSMessage {
		return &model.WSMessage{ID: id, ConnID: conn, Host: conn + ".test", Direction: model.WSServerToClient,
			Opcode: 1, Payload: []byte(payload), Time: time.Now()}
	}
	for _, f := range []*model.WSMessage{frame("1", "c1", "hello"), frame("2", "c2", "other")} {
		if err := st.SaveWSMessage(context.Background(), f); err != nil {
			t.Fatal(err)
		}
	}
	flow := sampleFlow("c1", "https://c1.test/ws", 101, "")
	flow.Protocol = model.ProtoWebSocket
	if err := st.SaveFlow(context.Background(), flow); err != nil {
		t.Fatal(err)
	}
	app := NewAppModel(st, nil, nil)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	app.Update(testKey("w"))
	v, ok := app.focusedView().(*websocketsView)
	if !ok {
		t.Fatalf("w opened %T", app.focusedView())
	}
	if len(v.shown) != 1 || !strings.Contains(v.View(), "hello") {
		t.Fatalf("frames of c1 not shown:\n%s", v.View())
	}
	app.Update(msg.WSFrame{Msg: frame("3", "c1", `{"live":true}`)})
	app.Update(msg.WSFrame{Msg: frame("3", "c1", `{"live":true}`)}) // already listed
	app.Update(msg.WSFrame{Msg: frame("4", "c2", "elsewhere")})
	if len(v.shown) != 2 || v.cursor != 1 || !strings.Contains(v.View(), `"live": true`) {
		t.Fatalf("live frame not followed: %d frames, cursor %d", len(v.shown), v.cursor)
	}
	app.Update(testKey("a"))
	if len(v.shown) != 2 { // the store holds one frame per connection
		t.Fatalf("all connections: %d frames, want 2", len(v.shown))
	}
	v.filter.in.SetValue("other")
	v.applyFilter()
	if len(v.shown) != 1 || v.shown[0].ConnID != "c2" {
		t.Fatalf("filter kept %d frames", len(v.shown))
	}
}

// ----------------------------------------------------------------- Layout --

// Long help texts and tool lists wrapped, which pushed the panes off screen.
func TestScreenNeverExceedsTheTerminal(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {120, 35}, {200, 60}} {
		app := toolApp(t, sampleFlow("01", "https://shop.test/a", 200, `{"a":1}`))
		app.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		for _, k := range []string{"", "1", "2", "3", "4", "5", "6", "7", "8", "9"} {
			if k != "" {
				app.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEsc}))
				app.Update(appKey(k))
			}
			if got := strings.Count(app.render(), "\n") + 1; got > size[1] {
				t.Errorf("%dx%d after %q: %d lines", size[0], size[1], k, got)
			}
		}
	}
}

// Column widths ignored cell padding, so Scope and Time were always cut off.
func TestHistoryShowsEveryColumn(t *testing.T) {
	for _, width := range []int{100, 160, 200} {
		h := NewHistoryModel(store.NewMemoryStore(), nil, width, 40)
		h.Update(msg.FlowCompleted{Flow: sampleFlow("01", "https://shop.test/a", 200, "x")})
		header, _, _ := strings.Cut(ansi.Strip(h.table.View()), "\n")
		for _, c := range []string{"Path", "Status", "Size", "Scope", "Time"} {
			if !strings.Contains(header, c) {
				t.Errorf("width %d: no %s column in %q", width, c, header)
			}
		}
	}
}

func TestNarrowHistoryKeepsThePath(t *testing.T) {
	for _, width := range []int{60, 78} {
		h := NewHistoryModel(store.NewMemoryStore(), nil, width, 20)
		h.Update(msg.FlowCompleted{Flow: sampleFlow("01", "https://shop.test/login", 200, "x")})
		if view := ansi.Strip(h.table.View()); !strings.Contains(view, "/login") || !strings.Contains(view, "Status") {
			t.Errorf("width %d hides the path or status:\n%s", width, view)
		}
	}
}

func TestHelpScrollsOnShortTerminals(t *testing.T) {
	app := toolApp(t)
	app.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	app.Update(testKey("?"))
	if out := ansi.Strip(app.render()); strings.Count(out, "\n")+1 > 24 || !strings.Contains(out, "to close") {
		t.Fatalf("help does not fit or hides how to close it:\n%s", out)
	}
	for range 100 {
		app.Update(testKey("j"))
	}
	if out := ansi.Strip(app.render()); !strings.Contains(out, ":clear / :wipe") {
		t.Fatalf("the last help line cannot be reached:\n%s", out)
	}
}

func TestTruncateKeepsCharactersAndStyles(t *testing.T) {
	if got := truncate("héllo wörld", 6); got != "héllo…" {
		t.Fatalf("got %q", got)
	}
	if got := truncate(stErr.Render("abcdef"), 4); ansi.Strip(got) != "abc…" {
		t.Fatalf("styled text was cut inside an escape sequence: %q", got)
	}
}
