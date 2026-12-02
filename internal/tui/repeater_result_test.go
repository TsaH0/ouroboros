package tui

import (
	"context"
	"strings"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/store"
)

func teapot() *model.Message {
	return &model.Message{HTTPVersion: "HTTP/1.1", StatusCode: 418, Body: []byte("teapot-body")}
}

func newRepeaterView(id string) *repeaterView {
	flow := &model.Flow{ID: "flow-" + id, Request: &model.Message{Method: "GET", URL: "https://example.test/"}}
	rm := NewRepeaterModel(flow, 120, 40)
	return &repeaterView{RepeaterModel: &rm, id: id}
}

func TestRepeaterPaneShowsReplayResponse(t *testing.T) {
	rv := newRepeaterView("rep-1")
	updated, _ := rv.Update(repeaterResultMsg{origin: "rep-1", resp: teapot()})
	out := updated.View()
	if !strings.Contains(out, "418") || !strings.Contains(out, "teapot-body") {
		t.Fatalf("repeater view does not show the response:\n%s", out)
	}
}

func TestRepeaterPaneIgnoresAnotherRepeatersResponse(t *testing.T) {
	rv := newRepeaterView("rep-1")
	updated, _ := rv.Update(repeaterResultMsg{origin: "rep-2", resp: teapot()})
	if strings.Contains(updated.View(), "teapot-body") {
		t.Fatal("repeater rep-1 displayed a response that belongs to rep-2")
	}
}

func TestRepeaterSendIsStampedWithItsOrigin(t *testing.T) {
	rv := newRepeaterView("rep-7")
	_, cmd := rv.Update(testKey("s"))
	if cmd == nil {
		t.Fatal("s should produce a send command")
	}
	send, ok := cmd().(repeaterSendMsg)
	if !ok {
		t.Fatalf("expected repeaterSendMsg, got %T", cmd())
	}
	if send.origin != "rep-7" {
		t.Fatalf("send origin = %q, want rep-7", send.origin)
	}
}

func TestAppDeliversReplayResultToFloatingRepeater(t *testing.T) {
	app := NewAppModel(store.NewMemoryStore(), nil, nil)
	app.width, app.height, app.ready = 120, 40, true
	app.openFloating(newRepeaterView("float-1"))

	app.Update(repeaterResultMsg{origin: "float-1", resp: teapot()})

	if !strings.Contains(app.floating.View(), "418") {
		t.Fatalf("floating repeater does not show the response:\n%s", app.floating.View())
	}
}

func TestRepeaterOutOfScopeAsksThenConfirmedSendOverrides(t *testing.T) {
	rv := newRepeaterView("rep-1")
	updated, _ := rv.Update(repeaterScopeBlockMsg{origin: "rep-1"})
	if !updated.(*repeaterView).scopeBlocked {
		t.Fatal("scope block message did not raise the confirmation prompt")
	}

	_, cmd := updated.Update(testKey("y"))
	if cmd == nil {
		t.Fatal("y should send the request")
	}
	send, ok := cmd().(repeaterSendMsg)
	if !ok {
		t.Fatalf("expected repeaterSendMsg, got %T", cmd())
	}
	if !send.override {
		t.Fatal("confirmed send must bypass the scope check (override)")
	}
}

type recordingReplayer struct {
	replays, overrides int
}

func (r *recordingReplayer) Replay(context.Context, *model.Flow, repeater.Edits) (*model.Message, error) {
	r.replays++
	return nil, repeater.ErrOutOfScope
}

func (r *recordingReplayer) ReplayOverride(context.Context, *model.Flow, repeater.Edits) (*model.Message, error) {
	r.overrides++
	return teapot(), nil
}

func TestAppConfirmedOutOfScopeSendUsesReplayOverride(t *testing.T) {
	app := NewAppModel(store.NewMemoryStore(), nil, nil)
	rec := &recordingReplayer{}
	app.repeaterSvc = rec
	flow := &model.Flow{ID: "f1", Request: &model.Message{Method: "GET", URL: "https://out.example/"}}

	_, cmd := app.Update(repeaterSendMsg{flow: flow, override: true, origin: "rep-1"})
	if cmd == nil {
		t.Fatal("expected a replay command")
	}
	res, ok := cmd().(repeaterResultMsg)
	if !ok {
		t.Fatalf("expected repeaterResultMsg, got %T", cmd())
	}
	if rec.overrides != 1 || rec.replays != 0 {
		t.Fatalf("replays=%d overrides=%d, want 0 and 1", rec.replays, rec.overrides)
	}
	if res.origin != "rep-1" {
		t.Fatalf("result origin = %q, want rep-1", res.origin)
	}
}

// Response bodies come from the network: control sequences must not reach
// the terminal (they can clear the screen, move the cursor, set the title).
func TestRepeaterResponseBodyIsSanitized(t *testing.T) {
	rv := newRepeaterView("rep-1")
	// A text page with escape sequences embedded (short, mostly-control
	// bodies are shown as a hex dump instead, which is also safe).
	page := "<html>before " + strings.Repeat("lorem ipsum ", 3) + "\x1b[2J\x1b]0;pwned\x07 after</html>"
	hostile := &model.Message{HTTPVersion: "HTTP/1.1", StatusCode: 200, Body: []byte(page)}
	updated, _ := rv.Update(repeaterResultMsg{origin: "rep-1", resp: hostile})
	out := updated.View()
	if strings.Contains(out, "\x1b[2J") || strings.Contains(out, "\x1b]0;") {
		t.Fatalf("raw escape sequence from the response body reached the view: %q", out)
	}
	if !strings.Contains(out, "before") || !strings.Contains(out, "after") {
		t.Fatalf("body text missing from view: %q", out)
	}
}
