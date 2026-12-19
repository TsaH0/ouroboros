package tui

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/matchreplace"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/store"
)

func toolApp(t *testing.T, flows ...*model.Flow) *AppModel {
	t.Helper()
	st := store.NewMemoryStore()
	for _, f := range flows {
		if err := st.SaveFlow(context.Background(), f); err != nil {
			t.Fatal(err)
		}
	}
	app := NewAppModel(st, nil, scopeWithWildcard(st))
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	return app
}

func sampleFlow(id, rawURL string, status int, body string) *model.Flow {
	return &model.Flow{
		ID: id, StartTime: time.Now(), Scheme: "https", Host: "shop.test", State: model.FlowCompleted, ScopeStatus: model.ScopeInScope,
		Request: &model.Message{Method: "GET", URL: rawURL, HTTPVersion: "HTTP/1.1",
			Headers: map[string][]string{"Host": {"shop.test"}, "Cookie": {"sid=YWRtaW46dHJ1ZQ=="}}},
		Response: &model.Message{StatusCode: status, HTTPVersion: "HTTP/1.1", Headers: map[string][]string{"Content-Type": {"text/html"}}, Body: []byte(body)},
	}
}

// run executes cmd (and any batch) synchronously, feeding results back.
func run(app *AppModel, cmd tea.Cmd) {
	for i := 0; cmd != nil && i < 20; i++ {
		out := cmd()
		switch v := out.(type) {
		case tea.BatchMsg:
			for _, c := range v {
				run(app, c)
			}
			return
		case nil:
			return
		default:
			if _, isBlink := out.(interface{ Blink() }); isBlink {
				return
			}
			_, cmd = app.Update(out)
		}
	}
}

func focused(app *AppModel) any { return app.ws.FocusedPane().View }

func TestNumberedWorkspacesOpenOnceAndRefocus(t *testing.T) {
	app := toolApp(t)
	want := map[string]string{"1": "*tui.targetView", "3": "*tui.repeaterTabsView", "4": "*tui.InterceptModel",
		"5": "*tui.issuesView", "6": "*tui.decoderView", "7": "*tui.comparerView", "8": "*tui.loggerView", "9": "*tui.scopeView", "2": "*tui.HistoryModel"}
	for _, k := range []string{"1", "3", "4", "5", "6", "7", "8", "9", "2"} {
		app.Update(appKey(k))
		if got := typeName(focused(app)); got != want[k] {
			t.Fatalf("key %s focused %s, want %s", k, got, want[k])
		}
	}
	n := len(app.ws.Layout().Panes())
	app.Update(appKey("6"))
	app.Update(appKey("6"))
	if len(app.ws.Layout().Panes()) != n {
		t.Fatal("reopening a workspace must refocus, not add panes")
	}
}

func typeName(v any) string { return fmt.Sprintf("%T", v) }

func TestPaletteOpensToolsAndKeepsLegacyCommands(t *testing.T) {
	app := toolApp(t)
	openFromPalette(app, "deco")
	if _, ok := focused(app).(*decoderView); !ok {
		t.Fatalf("palette 'deco' focused %T", focused(app))
	}
	if app.commandMode {
		t.Fatal("palette should close after running")
	}
	app.Update(ctrlKey('p'))
	if !strings.Contains(app.View().Content, "Command palette") {
		t.Fatal("palette overlay not rendered")
	}
	app.Update(appKey("esc"))
	openFromPalette(app, "nonsense")
	if !strings.Contains(app.toast, "Unknown command") {
		t.Fatalf("toast %q", app.toast)
	}
}

// A tool view that uses letters must receive them even though the same
// letters are global shortcuts elsewhere ("i" imports scope from History).
func TestDecoderOwnsLettersAndChainsTransforms(t *testing.T) {
	app := toolApp(t, sampleFlow("f1", "https://shop.test/", 200, "ok"))
	rules := len(app.scopeMgr.Rules())
	app.Update(appKey("6"))
	app.Update(appKey("i"))
	if len(app.scopeMgr.Rules()) != rules {
		t.Fatal("'i' in the Decoder imported scope instead of editing")
	}
	for _, r := range "aGVsbG8=" {
		app.Update(appKey(string(r)))
	}
	app.Update(appKey("esc"))
	app.Update(appKey("a"))
	for _, r := range "base64-decode" {
		app.Update(appKey(string(r)))
	}
	app.Update(appKey("enter"))
	dv := focused(app).(*decoderView)
	if got := string(dv.output()); got != "hello" {
		t.Fatalf("decoder output %q (steps %v)", got, dv.steps)
	}
}

func TestSendToComparerAndRepeaterFromHistory(t *testing.T) {
	app := toolApp(t, sampleFlow("f1", "https://shop.test/a", 200, "line1\nline2\n"), sampleFlow("f2", "https://shop.test/b", 200, "line1\nCHANGED\n"))
	h := focused(app).(*HistoryModel)
	h.table.SetCursor(0)
	app.Update(ctrlKey('s'))
	if app.sendTo == nil {
		t.Fatal("ctrl+s did not open Send-To")
	}
	app.Update(appKey("a"))
	app.Update(appKey("2"))
	h.table.SetCursor(1)
	app.Update(ctrlKey('s'))
	app.Update(appKey("b"))
	cv := focused(app).(*comparerView)
	if cv.a == nil || cv.b == nil {
		t.Fatal("comparer slots not filled")
	}
	out := cv.View()
	if !strings.Contains(out, "+1 −1") {
		t.Fatalf("diff summary missing:\n%s", out)
	}

	app.Update(appKey("2"))
	app.Update(ctrlKey('s'))
	app.Update(appKey("r"))
	rv, ok := focused(app).(*repeaterTabsView)
	if !ok || len(rv.tabs) != 1 || !strings.Contains(rv.tabs[0].m.urlIn.Value(), "shop.test") {
		t.Fatalf("repeater tab not created: %T", focused(app))
	}
}

func TestInspectorDecodesCookiesAndParams(t *testing.T) {
	app := toolApp(t, sampleFlow("f1", "https://shop.test/p?next=%2Fadmin%3Fx%3D1", 200, "ok"))
	app.Update(appKey("I"))
	iv, ok := app.floating.(*inspectorView)
	if !ok {
		t.Fatalf("I opened %T", app.floating)
	}
	text := strings.Join(iv.lines, "\n")
	for _, want := range []string{"Query parameters", "/admin?x=1", "Request cookies", "admin:true"} {
		if !strings.Contains(text, want) {
			t.Fatalf("inspector missing %q:\n%s", want, text)
		}
	}
	app.Update(appKey("q"))
	run(app, func() tea.Msg { return backToListMsg{} })
	if app.floating != nil {
		t.Fatal("inspector did not close")
	}
}

func TestZoomKey(t *testing.T) {
	app := toolApp(t)
	app.Update(appKey("6"))
	app.Update(appKey("esc"))
	app.Update(appKey("z"))
	if !app.ws.Zoomed() {
		t.Fatal("z did not zoom")
	}
}

func TestHistoryAcceptsQueryLanguage(t *testing.T) {
	app := toolApp(t, sampleFlow("f1", "https://shop.test/a", 200, "ok"), sampleFlow("f2", "https://shop.test/b.js", 404, "nope"))
	h := focused(app).(*HistoryModel)
	h.searchQuery = "status:4xx"
	h.applyFilter()
	if len(h.rows) != 1 {
		t.Fatalf("status:4xx rows = %d", len(h.rows))
	}
	h.searchQuery = "-ext:js"
	h.applyFilter()
	if len(h.rows) != 1 {
		t.Fatalf("-ext:js rows = %d", len(h.rows))
	}
	h.searchQuery = "host:" // incomplete while typing: falls back to substring
	h.applyFilter()
	if len(h.rows) != 0 && len(h.rows) != 2 {
		t.Fatalf("incomplete query rows = %d", len(h.rows))
	}
}

func TestParseEditedRequestAndResponse(t *testing.T) {
	base := &model.Flow{Scheme: "https", Host: "shop.test"}
	req, err := parseEditedRequest([]byte("POST /api?q=1 HTTP/1.1\nHost: shop.test\nContent-Length: 3\nX-A: 1\n\nnew body"), base)
	if err != nil {
		t.Fatal(err)
	}
	if req.URL != "https://shop.test/api?q=1" || string(req.Body) != "new body" || req.Headers["Content-Length"][0] != "8" || req.Headers["X-A"][0] != "1" {
		t.Fatalf("%+v", req)
	}
	if _, err := parseEditedRequest([]byte("GET / HTTP/1.1\n\n"), nil); err == nil {
		t.Fatal("missing host must be an error")
	}
	resp, err := parseEditedResponse([]byte("HTTP/1.1 403 Forbidden\r\nX-Y: z\r\n\r\ndenied"))
	if err != nil || resp.StatusCode != 403 || resp.Headers["X-Y"][0] != "z" || string(resp.Body) != "denied" {
		t.Fatalf("%+v %v", resp, err)
	}
	if _, err := parseEditedResponse([]byte("garbage")); err == nil {
		t.Fatal("bad status line must be an error")
	}
}

// fakeResponses adds response interception to the intercept fake.
type fakeResponses struct {
	fakeIntercepts
	respForwarded []msg.ForwardInterceptedResponse
	respDropped   []string
}

func (f *fakeResponses) IsResponseInterceptPending(string) bool { return true }
func (f *fakeResponses) HandleResponseCommand(c msg.ForwardInterceptedResponse) {
	f.respForwarded = append(f.respForwarded, c)
}
func (f *fakeResponses) HandleResponseCommandDrop(c msg.DropInterceptedResponse) {
	f.respDropped = append(f.respDropped, c.FlowID)
}

func TestPausedResponsesQueueAndForward(t *testing.T) {
	app := toolApp(t)
	fake := &fakeResponses{}
	app.proxy = fake
	f := sampleFlow("r1", "https://shop.test/x", 200, "body")
	app.Update(msg.ResponseInterceptionRequired{FlowID: f.ID, Flow: f})
	im, ok := focused(app).(*InterceptModel)
	if !ok || !im.IsResponse("r1") {
		t.Fatalf("response not queued: %T", focused(app))
	}
	if !strings.Contains(im.View(), "◀200") {
		t.Fatal("queue should mark paused responses")
	}
	app.Update(appKey("f"))
	if len(fake.respForwarded) != 1 || len(fake.forwarded) != 0 || im.Len() != 0 {
		t.Fatalf("forward went to the wrong channel: resp=%v req=%v", fake.respForwarded, fake.forwarded)
	}
}

func TestEngineBackedRepeaterRecordsTimingAndHistory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "pong "+r.URL.Path) }))
	defer srv.Close()
	st := store.NewMemoryStore()
	eng, err := engine.New(context.Background(), st, engine.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	app := NewAppModel(st, nil, eng.Scope)
	app.SetEngine(eng)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	app.sendToRepeater(&model.Flow{ID: "p1", Request: &model.Message{Method: "GET", URL: srv.URL + "/one"}})
	rv := focused(app).(*repeaterTabsView)

	_, cmd := app.Update(appKey("s"))
	run(app, cmd)
	tab := rv.tabs[0]
	if len(tab.hist) != 1 || tab.hist[0].resp == nil || string(tab.hist[0].resp.Body) != "pong /one" {
		t.Fatalf("history %+v", tab.hist)
	}
	if tab.m.timing == "" || tab.hist[0].flow == nil || tab.hist[0].flow.ParentFlowID != "p1" {
		t.Fatalf("timing %q flow %+v", tab.m.timing, tab.hist[0].flow)
	}

	tab.m.urlIn.SetValue(srv.URL + "/two")
	_, cmd = app.Update(appKey("s"))
	run(app, cmd)
	app.Update(appKey("<"))
	if tab.histIdx != 0 || !strings.HasSuffix(tab.m.urlIn.Value(), "/one") || string(tab.m.resp.Body) != "pong /one" {
		t.Fatalf("history back: idx %d url %s", tab.histIdx, tab.m.urlIn.Value())
	}
	app.Update(appKey(">"))
	if !strings.HasSuffix(tab.m.urlIn.Value(), "/two") {
		t.Fatal("history forward")
	}
	flows, _ := st.ListFlows(context.Background())
	if len(flows) != 2 {
		t.Fatalf("recorded %d flows, want 2", len(flows))
	}
}

func TestMatchReplaceRuleFormPersists(t *testing.T) {
	st := store.NewMemoryStore()
	eng, err := engine.New(context.Background(), st, engine.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	app := NewAppModel(st, nil, eng.Scope)
	app.SetEngine(eng)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	openFromPalette(app, "match-replace")
	app.Update(appKey("a"))
	for _, r := range "req-header |  | X-Test: 1" {
		app.Update(appKey(string(r)))
	}
	app.Update(appKey("enter"))
	rules := eng.MatchReplace.Rules()
	if len(rules) != 1 || rules[0].Part != matchreplace.RequestHeader || rules[0].Replace != "X-Test: 1" {
		t.Fatalf("rules %+v", rules)
	}
	if s, _ := st.GetSetting(context.Background(), engine.KeyMatchReplace); s == "" {
		t.Fatal("rule not persisted")
	}
	app.Update(appKey("a"))
	for _, r := range "bogus | x | y" {
		app.Update(appKey(string(r)))
	}
	app.Update(appKey("enter"))
	if sv := focused(app).(*settingsView); sv.err == "" || len(eng.MatchReplace.Rules()) != 1 {
		t.Fatal("invalid rule should be rejected with an error")
	}
}

// Repeater sends are recorded as flows but belong in the Logger, not in
// Proxy history.
func TestProxyHistoryShowsOnlyProxiedFlows(t *testing.T) {
	rep := sampleFlow("r1", "https://shop.test/r", 200, "x")
	rep.Source = model.SourceRepeater
	app := toolApp(t, sampleFlow("p1", "https://shop.test/p", 200, "x"), rep)
	h := focused(app).(*HistoryModel)
	if len(h.rows) != 1 {
		t.Fatalf("history rows = %d, want only the proxied flow", len(h.rows))
	}
	live := sampleFlow("r2", "https://shop.test/r2", 200, "x")
	live.Source = model.SourceRepeater
	app.Update(msg.FlowCompleted{Flow: live})
	if len(h.rows) != 1 {
		t.Fatal("a live Repeater flow appeared in Proxy history")
	}
}
