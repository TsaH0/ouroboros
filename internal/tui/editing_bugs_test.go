package tui

import (
	"bytes"
	"compress/gzip"
	"sort"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// fakeIntercepts stands in for the proxy's intercept channel.
type fakeIntercepts struct {
	pending   map[string]bool
	forwarded []msg.ForwardInterceptedFlow
	dropped   []string
}

func (f *fakeIntercepts) IsInterceptPending(id string) bool { return f.pending[id] }
func (f *fakeIntercepts) HandleInterceptCommand(c msg.ForwardInterceptedFlow) {
	f.forwarded = append(f.forwarded, c)
	delete(f.pending, c.FlowID)
}
func (f *fakeIntercepts) HandleInterceptCommandDrop(c msg.DropInterceptedFlow) {
	f.dropped = append(f.dropped, c.FlowID)
	delete(f.pending, c.FlowID)
}
func (f *fakeIntercepts) SetInterceptService(intercept.Service) {}

func keyCode(code rune) tea.KeyPressMsg { return tea.KeyPressMsg(tea.Key{Code: code}) }

func typeText(t *testing.T, update func(tea.KeyPressMsg), text string) {
	t.Helper()
	for _, r := range text {
		update(tea.KeyPressMsg(tea.Key{Text: string(r), Code: r}))
	}
}

func pausedFlow(id string) *model.Flow {
	return &model.Flow{
		ID: id, Host: "example.test", State: model.FlowIntercepted,
		Request: &model.Message{Method: "GET", URL: "https://example.test/", Headers: map[string][]string{"Accept": {"*/*"}}},
	}
}

func paneIDs(ws *workspace.Manager) []string {
	var ids []string
	if ws.Layout() == nil {
		return ids
	}
	for _, p := range ws.Layout().Panes() {
		ids = append(ids, p.ID)
	}
	sort.Strings(ids)
	return ids
}

// --- Insert mode must type letters, not run commands -----------------------

// Typing "https" in the Repeater URL used to send the request at the 's', and
// j/k moved focus instead of typing.
func TestRepeaterInsertModeTypesCommandLetters(t *testing.T) {
	rv := newRepeaterView("rep-1")
	var cmds []tea.Cmd
	update := func(k tea.KeyPressMsg) {
		updated, cmd := rv.Update(k)
		rv = updated.(*repeaterView)
		cmds = append(cmds, cmd)
	}
	update(testKey("j")) // normal mode: move to URL
	update(testKey("i")) // insert mode
	rv.urlIn.SetValue("")
	cmds = nil
	typeText(t, update, "https://jsk.test/q")

	if got := rv.urlIn.Value(); got != "https://jsk.test/q" {
		t.Fatalf("URL = %q, want every typed letter (s/j/k must not be commands in insert mode)", got)
	}
	if rv.focusIdx != 1 || !rv.editing {
		t.Fatalf("focus=%d editing=%v, want still editing the URL", rv.focusIdx, rv.editing)
	}

	// The non-printable keys still work in insert mode.
	update(keyCode(tea.KeyTab))
	if rv.focusIdx != 2 {
		t.Fatalf("tab should move to headers, focus=%d", rv.focusIdx)
	}
	_, cmd := rv.Update(keyCode(tea.KeyF5))
	if cmd == nil {
		t.Fatal("f5 should send from insert mode")
	}
	if _, ok := cmd().(repeaterSendMsg); !ok {
		t.Fatal("f5 should produce a repeaterSendMsg")
	}
}

// In the intercept editor 'd' dropped the paused request and 'f' forwarded it
// while the user was typing, e.g. "/admin/delete".
func TestDetailInsertModeTypesCommandLetters(t *testing.T) {
	d := NewDetailModel(pausedFlow("f1"), 120, 40)
	// A letter consumed as a command (d = drop, f = forward) is not typed, so
	// the URL assertion below catches it. Commands are not executed here:
	// the text cursor's blink command sleeps.
	update := func(k tea.KeyPressMsg) { d, _ = d.Update(k) }
	update(testKey("e"))
	update(keyCode(tea.KeyTab)) // method -> URL
	d.urlIn.SetValue("")
	typeText(t, update, "/admin/delete?fjk=1")

	if got := d.urlIn.Value(); got != "/admin/delete?fjk=1" {
		t.Fatalf("URL = %q, want every typed letter", got)
	}
	if !d.editing || d.focusIdx != 1 {
		t.Fatalf("editing=%v focus=%d, want still editing the URL", d.editing, d.focusIdx)
	}
}

// --- Floating editor -------------------------------------------------------

// Typing 'q' (e.g. "?q=") in the floating intercept editor closed it, and esc
// closed it instead of leaving insert mode; both discarded the edits.
func TestFloatingDetailStaysOpenWhileTyping(t *testing.T) {
	app := NewAppModel(store.NewMemoryStore(), nil, nil)
	app.width, app.height, app.ready = 120, 40, true
	d := NewDetailModel(pausedFlow("f1"), 120, 40)
	app.openFloating(&detailView{DetailModel: &d, id: "detail-float-1"})

	press := func(k tea.KeyPressMsg) { app.Update(k) }
	press(testKey("e"))
	press(keyCode(tea.KeyTab))
	typeText(t, press, "?q=1")

	dv, ok := app.floating.(*detailView)
	if !ok {
		t.Fatal("typing 'q' closed the floating editor")
	}
	if !strings.HasSuffix(dv.urlIn.Value(), "?q=1") {
		t.Fatalf("URL = %q, want the typed text", dv.urlIn.Value())
	}

	press(testKey("esc"))
	dv, ok = app.floating.(*detailView)
	if !ok {
		t.Fatal("esc in insert mode closed the editor instead of returning to normal mode")
	}
	if dv.editing {
		t.Fatal("esc should leave insert mode")
	}
}

func TestFloatingRepeaterStaysOpenWhileTyping(t *testing.T) {
	app := NewAppModel(store.NewMemoryStore(), nil, nil)
	app.width, app.height, app.ready = 120, 40, true
	app.openFloating(newRepeaterView("float-rep"))

	press := func(k tea.KeyPressMsg) { app.Update(k) }
	press(testKey("j"))
	press(testKey("i"))
	typeText(t, press, "q")
	rv, ok := app.floating.(*repeaterView)
	if !ok {
		t.Fatal("typing 'q' closed the floating repeater")
	}
	press(testKey("esc"))
	if _, ok := app.floating.(*repeaterView); !ok || rv.editing && app.floating.(*repeaterView).editing {
		t.Fatal("esc in insert mode should only leave insert mode")
	}
}

// A detail in a split pane reported IsEditing()=false, so global shortcuts
// (0/3/4/5/i/N/P/I and ':') fired while typing in it.
func TestDetailPaneInInsertModeSuppressesGlobalKeys(t *testing.T) {
	app := NewAppModel(store.NewMemoryStore(), nil, nil)
	app.width, app.height, app.ready = 120, 40, true
	d := NewDetailModel(pausedFlow("f1"), 120, 40)
	app.ws.SplitHSplit(&detailView{DetailModel: &d, id: "detail-1"})
	before := paneIDs(app.ws)

	app.Update(testKey("e"))
	app.Update(testKey("4")) // would open Scope
	app.Update(testKey(":")) // would enter command mode

	if after := paneIDs(app.ws); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("global key opened a pane while typing: %v -> %v", before, after)
	}
	if app.commandMode {
		t.Fatal("':' entered command mode while typing in the detail editor")
	}
	dv := app.ws.FocusedPane().View.(*detailView)
	if !strings.HasSuffix(dv.methodIn.Value(), "4:") {
		t.Fatalf("method = %q, want the typed characters", dv.methodIn.Value())
	}
}

// --- Closing the right view ------------------------------------------------

// Sending from a Repeater on a paused flow forwarded it, then closed whatever
// workspace pane had focus (often the Intercept queue), not the Repeater.
func TestRepeaterForwardOfPausedFlowClosesOnlyThatRepeater(t *testing.T) {
	app := NewAppModel(store.NewMemoryStore(), nil, nil)
	app.width, app.height, app.ready = 120, 40, true
	fake := &fakeIntercepts{pending: map[string]bool{"f1": true}}
	app.proxy = fake
	app.ensureInterceptModel()
	app.interceptModel.AddFlow(pausedFlow("f1"))
	app.ws.SplitHSplit(app.interceptModel)
	before := paneIDs(app.ws)
	app.openFloating(newRepeaterView("float-rep"))

	app.Update(repeaterSendMsg{flow: pausedFlow("f1"), origin: "float-rep"})

	if len(fake.forwarded) != 1 || fake.forwarded[0].FlowID != "f1" || fake.forwarded[0].Edited == nil {
		t.Fatalf("forwarded = %+v, want f1 with edits", fake.forwarded)
	}
	if app.floating != nil {
		t.Fatal("the floating repeater that sent the request should close")
	}
	if after := paneIDs(app.ws); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("a workspace pane was closed: %v -> %v", before, after)
	}
	if app.interceptModel.Len() != 0 {
		t.Fatal("forwarded flow is still listed in the intercept queue")
	}
}

func TestRepeaterPaneForwardOfPausedFlowClosesThatPane(t *testing.T) {
	app := NewAppModel(store.NewMemoryStore(), nil, nil)
	app.width, app.height, app.ready = 120, 40, true
	app.proxy = &fakeIntercepts{pending: map[string]bool{"f1": true}}
	app.ws.SplitHSplit(newRepeaterView("rep-pane"))
	app.ws.SplitHSplit(newRepeaterView("scope-x")) // focused, unrelated

	app.Update(repeaterSendMsg{flow: pausedFlow("f1"), origin: "rep-pane"})

	got := strings.Join(paneIDs(app.ws), ",")
	if strings.Contains(got, "rep-pane") || !strings.Contains(got, "scope-x") {
		t.Fatalf("panes = %s, want rep-pane closed and the focused scope-x kept", got)
	}
}

// Forward/Drop found the detail pane for the flow, then closed the focused
// pane instead of that one.
func TestForwardAndDropCloseTheMatchingDetailPane(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  tea.Msg
	}{
		{"forward", msg.ForwardInterceptedFlow{FlowID: "f1"}},
		{"drop", msg.DropInterceptedFlow{FlowID: "f1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := NewAppModel(store.NewMemoryStore(), nil, nil)
			app.width, app.height, app.ready = 120, 40, true
			app.proxy = &fakeIntercepts{pending: map[string]bool{"f1": true}}
			d := NewDetailModel(pausedFlow("f1"), 120, 40)
			app.ws.SplitHSplit(&detailView{DetailModel: &d, id: "detail-f1"})
			app.ws.SplitHSplit(newRepeaterView("rep-focused"))

			app.Update(tc.msg)

			got := strings.Join(paneIDs(app.ws), ",")
			if strings.Contains(got, "detail-f1") || !strings.Contains(got, "rep-focused") {
				t.Fatalf("panes = %s, want detail-f1 closed and rep-focused kept", got)
			}
		})
	}
}

// --- Rendering untrusted data ---------------------------------------------

// Headers, URL, version and error text were written to the terminal raw. Only
// bodies were sanitised.
func TestDetailSanitizesEveryNetworkField(t *testing.T) {
	f := &model.Flow{
		ID: "f1",
		Request: &model.Message{Method: "GET\x1b[2J", URL: "https://x.test/\x1b]0;pwned\x07", HTTPVersion: "HTTP/1.1",
			Headers: map[string][]string{"X-Evil\x1b[1A": {"a\x1b]52;c;Zm9v\x07b"}}},
		Response: &model.Message{StatusCode: 200, HTTPVersion: "HTTP/1.1\r\x1b[2K",
			Headers: map[string][]string{"Server": {"nginx\u009b2J"}}},
		Error: "boom \x1b[31m",
	}
	out := renderFlowDetail(f)
	for _, bad := range []string{"\x1b[2J", "\x1b]0;", "\x1b]52;", "\x1b[1A", "\x1b[2K", "\u009b", "\r", "\x07"} {
		if strings.Contains(out, bad) {
			t.Errorf("detail output contains raw %q", bad)
		}
	}
	for _, want := range []string{"X-Evil", "nginx", "pwned"} {
		if !strings.Contains(out, want) {
			t.Errorf("detail output lost the visible text %q", want)
		}
	}
}

func TestSanitizeForTUIStripsC1AndCarriageReturn(t *testing.T) {
	got := sanitizeForTUI("a\rb\u009b2Jc\u0085d\te\nf")
	if strings.ContainsAny(got, "\r\u009b\u0085") {
		t.Fatalf("sanitizeForTUI(...) = %q still has CR or C1 controls", got)
	}
	if !strings.Contains(got, "\te\nf") {
		t.Fatalf("tab and newline must be kept: %q", got)
	}
}

// A small gzip body that inflates to 64 MiB was fully decompressed just to
// render a 4 KB preview.
func TestGzipPreviewIsBounded(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	chunk := make([]byte, 1<<20)
	for i := 0; i < 64; i++ {
		zw.Write(chunk)
	}
	zw.Close()

	dec, err := tryGzip(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(dec) > 1<<20 {
		t.Fatalf("decompressed %d bytes to render a preview; must stop early", len(dec))
	}
	out := renderBody(buf.Bytes(), map[string][]string{"Content-Encoding": {"gzip"}}, "Response Body")
	if !strings.Contains(out, "truncated") {
		t.Fatalf("a capped decompression should say it was truncated:\n%.300s", out)
	}
}

// --- Stable output ---------------------------------------------------------

// Headers were printed in Go's random map order, so the editor text and the
// detail view reshuffled every time a flow was opened.
func TestHeadersRenderInSortedOrder(t *testing.T) {
	h := map[string][]string{}
	for _, k := range []string{"Zeta", "Accept", "Cookie", "X-B", "X-A", "Host", "User-Agent", "Referer", "Origin", "Content-Type"} {
		h[k] = []string{"v"}
	}
	want := []string{"Accept", "Content-Type", "Cookie", "Host", "Origin", "Referer", "User-Agent", "X-A", "X-B", "Zeta"}
	for name, render := range map[string]func(map[string][]string) string{
		"detail editor":   renderHeadersForEdit,
		"repeater editor": renderHeaders,
	} {
		var got []string
		for _, line := range strings.Split(strings.TrimSpace(render(h)), "\n") {
			got = append(got, strings.SplitN(line, ":", 2)[0])
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s order = %v, want %v", name, got, want)
		}
	}
	f := &model.Flow{ID: "f", Request: &model.Message{Method: "GET", URL: "/", Headers: h}}
	out := renderFlowDetail(f)
	last := -1
	for _, k := range want {
		i := strings.Index(out, k+":")
		if i < last {
			t.Fatalf("detail view headers not sorted (%s out of order)", k)
		}
		last = i
	}
}
