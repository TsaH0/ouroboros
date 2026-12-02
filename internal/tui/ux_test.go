package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/store"
)

func TestHistoryLiveSearchFilter(t *testing.T) {
	st := store.NewMemoryStore()
	_ = st.SaveFlow(context.Background(), &model.Flow{
		ID: "flow-0001", StartTime: time.Now(), Host: "api.acme.test", State: model.FlowCompleted,
		Request:  &model.Message{Method: "POST", URL: "https://api.acme.test/v1/login"},
		Response: &model.Message{StatusCode: 401, Body: []byte(`{"error":"denied"}`)},
	})
	_ = st.SaveFlow(context.Background(), &model.Flow{
		ID: "flow-0002", StartTime: time.Now(), Host: "cdn.acme.test", State: model.FlowCompleted,
		Request:  &model.Message{Method: "GET", URL: "https://cdn.acme.test/app.js"},
		Response: &model.Message{StatusCode: 200, Body: []byte("console.log(1)")},
	})

	h := NewHistoryModel(st, nil, 120, 30)
	if len(h.rows) != 2 {
		t.Fatalf("initial rows = %d, want 2", len(h.rows))
	}

	// Open search with '/' and type "401".
	h.Update(appKey("/"))
	if !h.searching {
		t.Fatal("expected searching=true after '/'")
	}
	for _, r := range "401" {
		h.Update(appKey(string(r)))
	}
	if len(h.rows) != 1 {
		t.Fatalf("filtered rows for '401' = %d, want 1", len(h.rows))
	}

	// Enter commits filter and exits search input.
	h.Update(appKey("enter"))
	if h.searching {
		t.Fatal("expected searching=false after enter")
	}
	if len(h.rows) != 1 {
		t.Fatalf("rows after enter = %d, want 1", len(h.rows))
	}

	// Esc clears active filter.
	h.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEsc}))
	if len(h.rows) != 2 {
		t.Fatalf("rows after esc clear = %d, want 2", len(h.rows))
	}
}

func TestHelpOverlayAndTopBar(t *testing.T) {
	st := store.NewMemoryStore()
	sc := scopeWithWildcard(st)
	app := NewAppModel(st, nil, sc)
	app.SetProxyAddr("127.0.0.1:8080")
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 35})

	view := app.View().Content
	if !strings.Contains(view, "OUROBOROS") || !strings.Contains(view, "127.0.0.1:8080") {
		t.Fatalf("expected top bar with brand and proxy addr, got:\n%s", view)
	}

	// Press '?' to open help overlay.
	app.Update(appKey("?"))
	if !app.showHelp {
		t.Fatal("expected showHelp=true after '?'")
	}
	helpView := app.View().Content
	if !strings.Contains(helpView, "Keyboard Reference") {
		t.Fatalf("expected keyboard reference in help view")
	}

	// Press '?' again to close.
	app.Update(appKey("?"))
	if app.showHelp {
		t.Fatal("expected showHelp=false after second '?'")
	}
}

func TestPrettyJSONAndCurlBuilder(t *testing.T) {
	out, ok := maybePrettyJSON([]byte(`{"a":1,"b":{"c":2}}`), map[string][]string{"Content-Type": {"application/json"}}, true)
	if !ok || !strings.Contains(string(out), "\n  \"a\": 1") {
		t.Fatalf("expected pretty-printed JSON, got ok=%v out=%q", ok, string(out))
	}

	flow := &model.Flow{
		Scheme: "https",
		Host:   "api.example.com",
		Request: &model.Message{
			Method:  "POST",
			URL:     "https://api.example.com/v1/items",
			Headers: map[string][]string{"Content-Type": {"application/json"}},
			Body:    []byte(`{"id":7}`),
		},
	}
	cmd := buildCurlFromFlow(flow)
	if !strings.Contains(cmd, "curl -sS -i -X 'POST' 'https://api.example.com/v1/items'") || !strings.Contains(cmd, "--data-raw '{\"id\":7}'") {
		t.Fatalf("unexpected curl output: %s", cmd)
	}
}
