package tui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

func engineApp(t *testing.T) (*AppModel, *engine.Engine) {
	t.Helper()
	st := sqliteStore(t)
	e, err := engine.New(context.Background(), st, engine.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	app := NewAppModel(st, e.Proxy, e.Scope)
	app.SetEngine(e)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	return app, e
}

// Ctrl+J is documented as "send" in insert mode, but the workspace took it to
// move the focus, and Ctrl+H (backspace in many terminals) did the same.
func TestInsertModeKeepsControlKeys(t *testing.T) {
	app := toolApp(t)
	rv, _ := app.openRepeaterTabs()
	rv.AddTab(sampleFlow("01A", "https://a.test/x", 200, "hi"))
	app.Update(appKey("i"))
	_, cmd := app.Update(ctrlKey('j'))
	if app.ws.FocusedPane().View != any(rv) {
		t.Fatal("ctrl+j moved the focus away from the editor")
	}
	if cmd == nil || !rv.tab().m.sending {
		t.Fatal("ctrl+j did not send")
	}
	app.Update(ctrlKey('h'))
	if app.ws.FocusedPane().View != any(rv) {
		t.Fatal("ctrl+h moved the focus away from the editor")
	}
}

// A second send while one was running recorded the wrong request in the
// tab's history.
func TestOneSendAtATimePerTab(t *testing.T) {
	rv := newRepeaterTabsView("r")
	rv.AddTab(sampleFlow("01A", "https://a.test/x", 200, "hi"))
	if _, cmd := rv.Update(appKey("s")); cmd == nil {
		t.Fatal("first send did nothing")
	}
	if _, cmd := rv.Update(appKey("s")); cmd != nil {
		t.Fatal("sent again before the first answer")
	}
}

// Stepping back through the history threw away unsent edits.
func TestHistoryStepKeepsUnsentEdits(t *testing.T) {
	rv := newRepeaterTabsView("r")
	rv.AddTab(sampleFlow("01A", "https://a.test/one", 200, "hi"))
	id := rv.tab().id
	for _, u := range []string{"https://a.test/one", "https://a.test/two"} {
		rv.tab().m.urlIn.SetValue(u)
		rv.Update(appKey("s"))
		rv.Update(repeaterResultMsg{origin: id, resp: teapot()})
	}
	rv.tab().m.urlIn.SetValue("https://a.test/draft")
	rv.Update(appKey("<"))
	if got := rv.tab().m.urlIn.Value(); got != "https://a.test/one" {
		t.Fatalf("one step back shows %q", got)
	}
	rv.Update(appKey(">"))
	rv.Update(appKey(">"))
	if got := rv.tab().m.urlIn.Value(); got != "https://a.test/draft" {
		t.Fatalf("the unsent edit is gone: %q", got)
	}
}

func TestDuplicatedBlankTabKeepsItsRequest(t *testing.T) {
	rv := newRepeaterTabsView("r")
	rv.AddTab(nil)
	rv.tab().m.urlIn.SetValue("https://a.test/typed")
	rv.Update(appKey("t"))
	if got := rv.tab().m.urlIn.Value(); len(rv.tabs) != 2 || got != "https://a.test/typed" {
		t.Fatalf("%d tabs, URL %q", len(rv.tabs), got)
	}
}

// Closing the pane discarded every tab with its history.
func TestRepeaterTabsOutliveTheirPane(t *testing.T) {
	app := toolApp(t)
	rv, _ := app.openRepeaterTabs()
	rv.AddTab(sampleFlow("01A", "https://a.test/x", 200, "hi"))
	rv.Update(appKey("s"))
	app.ws.CloseFocused()
	app.Update(repeaterResultMsg{origin: rv.tab().id, resp: teapot()})
	again, _ := app.openRepeaterTabs()
	if len(again.tabs) != 1 || len(again.tabs[0].hist) != 1 || again.tabs[0].m.sending {
		t.Fatalf("tabs = %+v", again.tabs)
	}
}

// The proxy asks servers only for encodings it can decode; a Repeater request
// taken from a browser's headers must too, or its response is unreadable.
func TestRepeaterAsksForReadableEncodings(t *testing.T) {
	f := sampleFlow("01A", "https://a.test/x", 200, "hi")
	f.Request.Headers = map[string][]string{"Accept-Encoding": {"gzip, br, zstd"}}
	m := NewRepeaterModel(f, 100, 40)
	if got := m.edits().Headers["Accept-Encoding"]; len(got) != 1 || strings.Contains(got[0], "br") || !strings.Contains(got[0], "gzip") {
		t.Errorf("Accept-Encoding = %q", got)
	}
	if f.Request.Headers["Accept-Encoding"][0] != "gzip, br, zstd" {
		t.Error("the captured flow was changed")
	}
	f.State = model.FlowIntercepted
	p := NewRepeaterModel(f, 100, 40)
	if got := p.edits().Headers["Accept-Encoding"][0]; got != "gzip, br, zstd" {
		t.Errorf("a paused request must be forwarded as it is, got %q", got)
	}
}

// Text widgets turn tabs into spaces, so hashes of a loaded body were wrong.
func TestDecoderWorksOnTheOriginalBytes(t *testing.T) {
	v := newDecoderView("d")
	in := []byte("a\tb\r\n\x00\xff")
	v.steps = []string{"sha256"}
	v.SetInput(in)
	sum := sha256.Sum256(in)
	if got := string(v.output()); got != hex.EncodeToString(sum[:]) {
		t.Errorf("sha256 = %s", got)
	}
}

// Enter did nothing once a body had 99 lines.
func TestLongBodiesAcceptNewLines(t *testing.T) {
	f := sampleFlow("01A", "https://a.test/x", 200, "hi")
	f.Request.Body = []byte(strings.Repeat("x\n", 150))
	m := NewRepeaterModel(f, 100, 40)
	m.editing, m.focusIdx = true, fieldBody
	m.focusField()
	before := strings.Count(m.bodyIn.Value(), "\n")
	m, _ = m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if got := strings.Count(m.bodyIn.Value(), "\n"); got != before+1 {
		t.Errorf("%d line breaks, want %d", got, before+1)
	}
}

// Editors end files with a newline, which became part of the body.
func TestEditorNewlineIsNotPartOfTheBody(t *testing.T) {
	for _, c := range []struct{ before, after, want string }{
		{"H\r\n\r\nabc", "H\r\n\r\nabc\n", "H\r\n\r\nabc"},
		{"H\r\n\r\nabc", "H\r\n\r\nabc\r\n", "H\r\n\r\nabc"},
		{"H\r\n\r\nabc\n", "H\r\n\r\nabcd\n", "H\r\n\r\nabcd\n"},
		{"H\r\n\r\nabc", "H\r\n\r\nabcd", "H\r\n\r\nabcd"},
	} {
		if got := dropEditorNewline([]byte(c.before), []byte(c.after)); string(got) != c.want {
			t.Errorf("%q → %q, want %q", c.after, got, c.want)
		}
	}
}

func TestRuleFormAllowsPipes(t *testing.T) {
	r, err := parseRuleForm(`resp-body | foo\|bar | x | y | note`)
	if err != nil || r.Match != "foo|bar" || r.Replace != "x" || !r.Regex || r.Comment != "note" {
		t.Errorf("%+v, %v", r, err)
	}
}

// Reopening the options showed response interception as off while it was on.
func TestResponseInterceptStateSurvivesThePane(t *testing.T) {
	app, _ := engineApp(t)
	state := func() string {
		for _, o := range newSettingsView(app.eng, "s", 1).options() {
			if o.label == "Intercept responses" {
				return o.value
			}
		}
		return ""
	}
	off := state()
	v := newSettingsView(app.eng, "s", 1)
	v.options()[1].act(v)
	if state() == off {
		t.Error("the option still reads off")
	}
}

func TestUpstreamPasswordIsNotShown(t *testing.T) {
	app, e := engineApp(t)
	o := e.Proxy.Options()
	o.UpstreamProxy = "http://user:hunter2@127.0.0.1:3128"
	if err := e.SetProxyOptions(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	v := newSettingsView(app.eng, "s", 1)
	v.Resize(120, 30)
	if out := v.View(); strings.Contains(out, "hunter2") || !strings.Contains(out, "127.0.0.1:3128") {
		t.Error("the options page shows the proxy password")
	}
}

// Logger ignored body~ although its hint suggests it, listed the oldest entry
// first, and kept showing wiped entries.
func TestLoggerSearchesBodiesNewestFirst(t *testing.T) {
	app, e := engineApp(t)
	for _, f := range []*model.Flow{
		sampleFlow("01A", "https://a.test/one", 200, "nothing"),
		sampleFlow("01B", "https://a.test/two", 200, "a needle here"),
		sampleFlow("01C", "https://a.test/three", 200, "needle again"),
	} {
		if err := e.Store.SaveFlow(context.Background(), f); err != nil {
			t.Fatal(err)
		}
		e.Logger.Add(f)
	}
	v := newLoggerView(app.eng, "l")
	if v.entries[0].ID != "01C" {
		t.Errorf("first entry is %s, want the newest", v.entries[0].ID)
	}
	v.filter.in.SetValue(`body~needle`)
	v.reload()
	if len(v.entries) != 2 || v.entries[0].ID != "01C" || v.entries[1].ID != "01B" {
		t.Errorf("entries = %+v", v.entries)
	}
	v.filter.in.SetValue("")
	v.reload()
	e.Logger.Clear()
	v.Update(toolTickMsg{})
	if len(v.entries) != 0 {
		t.Errorf("%d entries shown after the log was cleared", len(v.entries))
	}
}

func TestReconTargetMayContainQ(t *testing.T) {
	m := NewReconModel(nil, nil, 100, 40)
	for _, r := range "quora.com" {
		m, _ = m.Update(tea.KeyPressMsg(tea.Key{Text: string(r), Code: r}))
	}
	if got := m.target.Value(); got != "quora.com" {
		t.Errorf("target = %q", got)
	}
}

func TestReconCanRunAgainAndIsSanitized(t *testing.T) {
	m := NewReconModel(nil, nil, 100, 40)
	m, _ = m.Update(reconResultMsg{err: errors.New("bad \x1b]0;x\x07"), summary: &recon.ReconSummary{
		Target:          "a.test",
		Hosts:           []recon.Host{{Hostname: "h\x1b[2Jost"}},
		Endpoints:       []recon.Endpoint{{URL: "https://a.test/\x1b[2Jplain"}, {URL: "https://a.test/admin", Score: 9}},
		Technologies:    []recon.Technology{{Name: "n\x1b[2J", Version: "1", Host: "h"}},
		Vulnerabilities: []recon.Vulnerability{{Title: "t\x1b[2J", ExploitRef: "/p\x1b[2J"}},
	}})
	for tab := range reconTabNames {
		m.tab = reconTab(tab)
		if out := m.renderTab(); strings.Contains(out, "\x1b[2J") || strings.Contains(out, "\x1b]0") {
			t.Errorf("%s passes escape sequences on", reconTabNames[tab])
		}
	}
	m.tab = reconTabSummary
	if out := m.renderTab(); strings.Contains(out, "plain") {
		t.Error("an endpoint that is not interesting is listed as interesting")
	}
	m, _ = m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if m.summary != nil || m.err != nil {
		t.Error("enter should ask for the next target")
	}
}

// Panes get a size other than the whole window; Scope ignored it, so the rule
// under the cursor could be off the screen.
func TestScopeTablesFollowThePane(t *testing.T) {
	st := store.NewMemoryStore()
	mgr := scope.NewManager(st)
	for range 40 {
		mgr.AddRuleInMemory(literalHostRule("a.test", scope.ActionInclude, 1))
	}
	sm := NewScopeModel(mgr, st, 200, 100)
	v := &scopeView{ScopeModel: &sm, id: "s"}
	v.Resize(80, 24)
	if n := strings.Count(v.View(), "\n") + 1; n > 24 {
		t.Errorf("Scope draws %d lines in a pane of 24", n)
	}
}

// Rule changes in Scope did not reach the badges in History.
func TestScopeChangesReachHistory(t *testing.T) {
	st := store.NewMemoryStore()
	mgr := scope.NewManager(st)
	mgr.AddRuleInMemory(literalHostRule("a.test", scope.ActionInclude, 1))
	sm := NewScopeModel(mgr, st, 100, 40)
	_, cmd := sm.Update(appKey("d"))
	if cmd == nil {
		t.Fatal("no message after deleting a rule")
	}
	if _, ok := cmd().(msg.ScopePresetChangedMsg); !ok {
		t.Fatalf("got %T", cmd())
	}
}

func TestPresetPickerAcceptsSpace(t *testing.T) {
	st := store.NewMemoryStore()
	h := NewHistoryModel(st, scope.NewManager(st), 100, 40)
	h.OpenPresetPicker()
	h.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeySpace, Text: " "}))
	if h.pickingPreset {
		t.Error("space did not select the preset")
	}
}

func TestPaletteRunsHighlightedColonCommand(t *testing.T) {
	app := toolApp(t)
	app.executeCommand("wip")
	if !app.confirmWipe {
		t.Errorf("toast = %q", app.toast)
	}
}

// Forwarding a flow that had already timed out looked as if it had worked.
func TestForwardingAnExpiredFlowSaysSo(t *testing.T) {
	flow := pausedFlow("01A")
	app, fake := pausedApp(t, flow, nil)
	delete(fake.pending, flow.ID)
	if err := app.forwardEdited(forwardEditedMsg{flow: flow}); err == nil {
		t.Error("no error for a flow that is no longer paused")
	}
}

func TestInspectorSanitizesEverything(t *testing.T) {
	f := sampleFlow("01A", "https://a.test/x", 200, "hi")
	f.Response.Headers["Content-Type"] = []string{"text/\x1b[2Jhtml"}
	f.TLS = &model.TLSInfo{ServerName: "a\x1b[2J.test"}
	f.Tags = []string{"t\x1b[2J"}
	if strings.Contains(renderInspector(f), "\x1b[2J") {
		t.Error("escape sequence passed on")
	}
	if got := sanitizeForTUI("a\u202eb"); strings.Contains(got, "\u202e") {
		t.Error("text direction override passed on")
	}
}

func TestSequencerIgnoresMissingFlows(t *testing.T) {
	v := newSequencerView(missingFlows{store.NewMemoryStore()}, "s")
	v.src.SetValue("cookie:id")
	_, cmd := v.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if cmd != nil {
		v.Update(cmd())
	}
	if v.err == nil {
		t.Error("want an error about too few tokens")
	}
}

// missingFlows lists a flow that is deleted before it is read.
type missingFlows struct{ store.Store }

func (missingFlows) QueryFlows(context.Context, store.FlowQuery) (*store.FlowPage, error) {
	return &store.FlowPage{Flows: []model.FlowSummary{{ID: "gone"}}}, nil
}
func (missingFlows) GetFlow(context.Context, string) (*model.Flow, error) { return nil, nil }

func TestEditedRequestKeepsItsTarget(t *testing.T) {
	base := &model.Flow{Scheme: "https", Host: "real.test", Request: &model.Message{Method: "GET", URL: "https://real.test/a",
		Headers: map[string][]string{"Host": {"virtual.test"}}}}
	for _, c := range []struct{ raw, url, host string }{
		{"GET /b HTTP/1.1\nHost: virtual.test\n\n", "https://real.test/b", "virtual.test"},
		{"GET /b HTTP/1.1\nHost: other.test\n\n", "https://other.test/b", ""},
		{"GET https://real.test/c HTTP/1.1\nHost: other.test\n\n", "https://real.test/c", "other.test"},
	} {
		m, err := parseEditedRequest([]byte(c.raw), base)
		if err != nil || m.URL != c.url || headerGet(m.Headers, "Host") != c.host {
			t.Errorf("%q → %+v, %v", c.raw, m, err)
		}
	}
	for _, line := range []string{"HTTP/1.1 101 x", "HTTP/1.1 1000 x", "HTTP/1.1 abc x", "HTTP/1.1"} {
		if _, err := parseEditedResponse([]byte(line + "\n\n")); err == nil {
			t.Errorf("%q was accepted", line)
		}
	}
}

// Flows from an earlier session appeared in the Logger with a size of 0 and
// no type, because their bodies are not loaded.
func TestRestoredFlowsKeepTheirSizeAndType(t *testing.T) {
	f := sampleFlow("01A", "https://a.test/x", 200, "12345")
	restored := model.Summarize(model.Summarize(f).PartialFlow())
	if restored.RespLen != 5 || restored.MIME != "text/html" {
		t.Errorf("size %d, type %q", restored.RespLen, restored.MIME)
	}
}

// Times come back from the database in UTC; next to new entries they looked
// hours off.
func TestStoredTimesAreShownInLocalTime(t *testing.T) {
	old := time.Local
	time.Local = time.FixedZone("test", 5*3600)
	defer func() { time.Local = old }()
	at := time.Date(2026, 1, 2, 10, 20, 30, 0, time.UTC)

	app, e := engineApp(t)
	f := sampleFlow("01A", "https://a.test/x", 200, "hi")
	f.StartTime = at
	e.Logger.Add(f)
	lv := newLoggerView(app.eng, "l")
	lv.Resize(120, 20)
	ws := newWebsocketsView(app.store, "w")
	row := ws.row(&model.WSMessage{Time: at, Payload: []byte("x")})
	for name, out := range map[string]string{"logger": lv.View(), "websockets": row} {
		if !strings.Contains(out, "15:20:30") {
			t.Errorf("%s does not show local time:\n%s", name, out)
		}
	}
}
