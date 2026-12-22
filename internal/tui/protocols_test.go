package tui

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/store"
)

func TestPrettyViewDecodesStructuredBodies(t *testing.T) {
	f := sampleFlow("1", "https://a.test/graphql", 200, "")
	f.Request.Method = "POST"
	f.Request.Headers["Content-Type"] = []string{"application/json"}
	f.Request.Body = []byte(`{"query":"{me{id}}"}`)
	f.Response.Headers["Content-Type"] = []string{"application/x-protobuf"}
	f.Response.Body = []byte("\x0a\x03a\x1bb\x10\x07") // the text holds an escape character
	pretty := ansi.Strip(renderFlow(f, partBoth, viewPretty))
	for _, want := range []string{"GraphQL", "  me {\n    id\n  }", "protobuf", `1: 3 bytes 61 1b 62`, "2: 7"} {
		if !strings.Contains(pretty, want) {
			t.Errorf("%q missing from:\n%s", want, pretty)
		}
	}
	if raw := ansi.Strip(renderFlow(f, partBoth, viewRaw)); !strings.Contains(raw, `{"query":"{me{id}}"}`) {
		t.Errorf("Raw is not raw:\n%s", raw)
	}
	get := sampleFlow("2", "https://a.test/graphql?query=%7Bme%7Bid%7D%7D", 200, "")
	if out := ansi.Strip(renderFlow(get, partRequest, viewPretty)); !strings.Contains(out, "  me {") {
		t.Errorf("GraphQL in the URL is not shown:\n%s", out)
	}
	if out := ansi.Strip(renderFlow(get, partRequest, viewHeaders)); strings.Contains(out, "  me {") {
		t.Error("Headers mode shows the query")
	}
	// Decoded text comes from the network like any other.
	f.Response.Headers["Content-Type"] = []string{"text/event-stream"}
	f.Response.Body = []byte("data: a\x1b[2Jb\n\n")
	if out := renderFlow(f, partResponse, viewPretty); strings.Contains(out, "\x1b[2J") {
		t.Error("an escape sequence reached the terminal")
	}
}

type wsCall struct {
	parent   string
	opcode   int
	payload  string
	override bool
}

// wsApp shows the frames of connection c1 with a sender that records calls.
func wsApp(t *testing.T, calls *[]wsCall, answer func(wsCall) (*repeater.WSResult, error), frames ...*model.WSMessage) (*AppModel, *websocketsView) {
	t.Helper()
	st := store.NewMemoryStore()
	flow := sampleFlow("c1", "https://c1.test/ws", 101, "")
	flow.Protocol = model.ProtoWebSocket
	if err := st.SaveFlow(context.Background(), flow); err != nil {
		t.Fatal(err)
	}
	for i, f := range frames {
		f.ID, f.ConnID, f.Time = string(rune('a'+i)), "c1", time.Now()
		if err := st.SaveWSMessage(context.Background(), f); err != nil {
			t.Fatal(err)
		}
	}
	app := NewAppModel(st, nil, nil)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	run(app, app.openWebSockets("c1"))
	v := app.focusedView().(*websocketsView)
	v.send = func(_ context.Context, h *model.Flow, opcode int, payload []byte, override bool) (*repeater.WSResult, error) {
		c := wsCall{h.ID, opcode, string(payload), override}
		*calls = append(*calls, c)
		return answer(c)
	}
	return app, v
}

func wsPress(app *AppModel, keys ...tea.KeyPressMsg) {
	for _, k := range keys {
		_, cmd := app.Update(k)
		if v, ok := app.focusedView().(*websocketsView); ok && v.compose != nil && v.compose.cancel == nil {
			continue // typing: the command only blinks the cursor, which takes half a second
		}
		run(app, cmd)
	}
}

func okAnswer(wsCall) (*repeater.WSResult, error) {
	return &repeater.WSResult{Flow: &model.Flow{ID: "c2"}, Replies: 2}, nil
}

func TestWebSocketMessageIsEditedAndSent(t *testing.T) {
	var calls []wsCall
	app, v := wsApp(t, &calls, okAnswer, &model.WSMessage{Direction: model.WSClientToServer, Opcode: 1, Payload: []byte("hi")})
	wsPress(app, testKey("e"))
	if !v.IsEditing() || !strings.Contains(ansi.Strip(v.View()), "hi") {
		t.Fatalf("the editor did not open:\n%s", v.View())
	}
	wsPress(app, testKey("q"), ctrlKey('j')) // q is text here
	if len(calls) != 1 || calls[0] != (wsCall{"c1", 1, "hiq", false}) {
		t.Fatalf("calls %+v", calls)
	}
	if v.IsEditing() || v.connID != "c2" || !strings.Contains(app.toast, "2 replies") {
		t.Errorf("after sending: editing %v, connection %q, toast %q", v.IsEditing(), v.connID, app.toast)
	}
}

func TestWebSocketBinaryMessageIsEditedAsHex(t *testing.T) {
	var calls []wsCall
	app, v := wsApp(t, &calls, okAnswer, &model.WSMessage{Direction: model.WSClientToServer, Opcode: 2, Payload: []byte{0, 0xff, 9}})
	wsPress(app, testKey("e"))
	if !strings.Contains(ansi.Strip(v.View()), "00 ff 09") {
		t.Fatalf("no hex:\n%s", v.View())
	}
	wsPress(app, testKey("z"), ctrlKey('j'))
	if len(calls) != 0 || !v.IsEditing() || !strings.Contains(v.View(), "hex") {
		t.Fatalf("invalid hex was sent: %+v", calls)
	}
	v.compose.in.SetValue("00 ff 0a0B")
	wsPress(app, ctrlKey('t'), ctrlKey('j')) // as text, which servers must then reject
	if len(calls) != 1 || calls[0].opcode != 1 || hex.EncodeToString([]byte(calls[0].payload)) != "00ff0a0b" {
		t.Fatalf("calls %+v", calls)
	}
}

// A text area turns tabs into spaces, so such text must not go through one.
func TestWebSocketTextThatTheEditorWouldChangeIsSentUnchanged(t *testing.T) {
	var calls []wsCall
	app, _ := wsApp(t, &calls, okAnswer, &model.WSMessage{Direction: model.WSClientToServer, Opcode: 1, Payload: []byte("a\tb\r\n")})
	wsPress(app, testKey("e"), ctrlKey('j'))
	if len(calls) != 1 || calls[0].payload != "a\tb\r\n" {
		t.Fatalf("calls %+v", calls)
	}
}

func TestWebSocketSendOutOfScopeAsksFirst(t *testing.T) {
	var calls []wsCall
	answer := func(c wsCall) (*repeater.WSResult, error) {
		if !c.override {
			return nil, repeater.ErrOutOfScope
		}
		return okAnswer(c)
	}
	app, v := wsApp(t, &calls, answer, &model.WSMessage{Opcode: 1, Payload: []byte("x")})
	wsPress(app, testKey("e"), ctrlKey('j'))
	if !strings.Contains(ansi.Strip(v.View()), "OUT OF SCOPE") {
		t.Fatalf("no question:\n%s", v.View())
	}
	wsPress(app, testKey("n"))
	if len(calls) != 1 || !v.IsEditing() {
		t.Fatalf("n: calls %+v, editing %v", calls, v.IsEditing())
	}
	wsPress(app, ctrlKey('j'), testKey("y"))
	if len(calls) != 3 || !calls[2].override || calls[2].payload != "x" {
		t.Fatalf("y: calls %+v", calls)
	}
}

func TestWebSocketSendErrorKeepsTheText(t *testing.T) {
	var calls []wsCall
	app, v := wsApp(t, &calls, func(wsCall) (*repeater.WSResult, error) { return nil, errors.New("refused \x1b[2J") },
		&model.WSMessage{Opcode: 1, Payload: []byte("x")})
	wsPress(app, testKey("e"), testKey("y"), ctrlKey('j'))
	if out := v.View(); !v.IsEditing() || v.compose.in.Value() != "xy" || !strings.Contains(out, "refused") || strings.Contains(out, "\x1b[2J") {
		t.Fatalf("after an error:\n%s", out)
	}
	wsPress(app, testKey("esc"))
	if v.IsEditing() {
		t.Error("esc does not close the editor")
	}
}

func TestWebSocketFramesThatCannotBeResent(t *testing.T) {
	for name, f := range map[string]*model.WSMessage{
		"ping": {Opcode: 9}, "continuation": {Opcode: 0, Payload: []byte("x")}, "cut": {Opcode: 1, Payload: []byte("x"), Truncated: true},
	} {
		var calls []wsCall
		app, v := wsApp(t, &calls, okAnswer, f)
		wsPress(app, testKey("e"))
		if v.IsEditing() || app.toast == "" {
			t.Errorf("%s: editing %v, toast %q", name, v.IsEditing(), app.toast)
		}
	}
}

func TestWebSocketViewerFitsAndCyclesFormats(t *testing.T) {
	var calls []wsCall
	app, v := wsApp(t, &calls, okAnswer, &model.WSMessage{Opcode: 2, Payload: []byte("\x08\x07")})
	wsPress(app, testKey("x"))
	if !strings.Contains(ansi.Strip(v.View()), "08 07") {
		t.Errorf("no hex:\n%s", v.View())
	}
	wsPress(app, testKey("x"))
	if !strings.Contains(ansi.Strip(v.View()), "1: 7") {
		t.Errorf("no protobuf:\n%s", v.View())
	}
	wsPress(app, testKey("e"))
	for _, size := range [][2]int{{80, 24}, {40, 12}, {200, 60}} {
		v.Resize(size[0], size[1])
		if w, h := lipgloss.Size(v.View()); w > size[0] || h > size[1] {
			t.Errorf("%dx%d editor in a %dx%d pane", w, h, size[0], size[1])
		}
	}
}

func TestOptionsShowUpstreamTLS(t *testing.T) {
	app, e := engineApp(t)
	run(app, app.openSettings(1))
	v := app.focusedView().(*settingsView)
	for i, o := range v.options() {
		if o.label == "Verify server certificates" {
			v.cursor = i
		}
	}
	wsPress(app, testKey("enter"))
	if !e.Proxy.Options().InsecureUpstream || !strings.Contains(app.toast, "this run") {
		t.Errorf("insecure %v, toast %q", e.Proxy.Options().InsecureUpstream, app.toast)
	}
	if !strings.Contains(v.View(), "Client certificates") {
		t.Error("client certificates are not listed")
	}
}
