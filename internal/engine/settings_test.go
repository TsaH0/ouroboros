package engine

import (
	"context"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/store"
)

func newTestEngine(t *testing.T, st store.Store) *Engine {
	t.Helper()
	e, err := New(context.Background(), st, Config{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

// --upstream-proxy and friends hold for one run, but changing any option in
// the TUI used to save them for good.
func TestCommandLineOverridesAreNotSaved(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	e := newTestEngine(t, st)
	o := e.Proxy.Options()
	o.UpstreamProxy = "socks5://127.0.0.1:9050" // as cmd applies a flag
	if err := e.Proxy.SetOptions(o); err != nil {
		t.Fatal(err)
	}
	o.EnableHTTP2 = false // as the options pane changes a setting
	if err := e.SetProxyOptions(ctx, o); err != nil {
		t.Fatal(err)
	}
	if got := e.Proxy.Options(); got.UpstreamProxy == "" || got.EnableHTTP2 {
		t.Fatalf("active options = %+v", got)
	}
	if got := newTestEngine(t, st).Proxy.Options(); got.UpstreamProxy != "" || got.EnableHTTP2 {
		t.Fatalf("options after a restart = %+v", got)
	}
}

func TestClearHistoryKeepsIssueCounts(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	if _, err := st.SaveFinding(ctx, &model.Finding{ID: "1", CheckID: "c", Title: "t", Host: "a.test", URL: "https://a.test/x"}); err != nil {
		t.Fatal(err)
	}
	e := newTestEngine(t, st)
	if err := e.ClearHistory(ctx); err != nil {
		t.Fatal(err)
	}
	if rows := e.Sitemap.Flatten(nil, ""); len(rows) != 1 || rows[0].Issues != 1 {
		t.Fatalf("site map after clearing = %+v", rows)
	}
}
