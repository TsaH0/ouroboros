package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/bus"
	"github.com/TsaH0/ouroboros/internal/matchreplace"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/store"
)

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

// End to end: proxied traffic flows through Match & Replace and an
// extension, lands in the store, the logger and the sitemap, and the passive
// scanner raises a finding that is announced on the bus.
func TestEngineWiresProxyThroughEveryConsumer(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "Apache/2.4.1")
		io.WriteString(w, "<p>"+r.Header.Get("X-Mr")+"/"+r.Header.Get("X-Ext")+"</p>")
	}))
	defer upstream.Close()

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.star"), []byte(`
def on_request(req):
    req["headers"]["X-Ext"] = ["ext"]
`), 0o600)
	st := store.NewMemoryStore()
	e, err := New(context.Background(), st, Config{ExtensionsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.SetMatchReplaceRules(context.Background(), []matchreplace.Rule{{Enabled: true, Part: matchreplace.RequestHeader, Replace: "X-Mr: mr"}}); err != nil {
		t.Fatal(err)
	}
	findings := e.Bus.Subscribe(64, bus.Types(msg.FindingRaised{}))

	srv := httptest.NewServer(e.Proxy)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}).Get(upstream.URL + "/app/page?x=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "<p>mr/ext</p>" {
		t.Fatalf("hooks not applied: %q", body)
	}
	eventually(t, func() bool { return e.Logger.Len() == 1 && len(e.Sitemap.Flatten(nil, "")) == 1 })
	select {
	case <-findings.C:
	case <-time.After(3 * time.Second):
		t.Fatal("no finding raised")
	}
	fs, _ := st.ListFindings(context.Background(), store.FindingFilter{})
	if len(fs) == 0 {
		t.Fatal("finding not stored")
	}
	if s, _ := st.GetSetting(context.Background(), KeyMatchReplace); s == "" {
		t.Fatal("rules not persisted")
	}
}

func TestRepeaterSendsAreRecordedAndSettingsReload(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	st := store.NewMemoryStore()
	e, err := New(context.Background(), st, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Repeater.Send(context.Background(), nil, repeater.Edits{Method: "GET", URL: upstream.URL + "/r"}, false, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return e.Logger.Len() == 1 })
	flows, _ := st.ListFlows(context.Background())
	if len(flows) != 1 || flows[0].Source != model.SourceRepeater {
		t.Fatalf("%+v", flows)
	}
	if err := e.SetProxyOptions(context.Background(), proxy.Options{EnableHTTP2: false, PassThrough: []string{"*.apple.com"}}); err != nil {
		t.Fatal(err)
	}
	if e.SetProxyOptions(context.Background(), proxy.Options{UpstreamProxy: "gopher://x"}) == nil {
		t.Fatal("invalid options accepted")
	}
	e.Close()

	e2, err := New(context.Background(), st, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	if o := e2.Proxy.Options(); o.EnableHTTP2 || len(o.PassThrough) != 1 {
		t.Fatalf("options not reloaded: %+v", o)
	}
	if e2.Logger.Len() != 1 || len(e2.Sitemap.Flatten(nil, "")) != 1 {
		t.Fatal("views not seeded from the store")
	}
}

// Recon results used to live only in the UI, so list_recon in the MCP server
// was always empty and the site map lost discovered URLs on restart.
func TestReconRunsArePersistedOncePerRun(t *testing.T) {
	st, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "o.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e, err := New(context.Background(), st, Config{})
	if err != nil {
		t.Fatal(err)
	}
	run := &recon.ReconSummary{Target: "acme.test", CreatedAt: time.Now(),
		Endpoints: []recon.Endpoint{{URL: "https://acme.test/found", Host: "acme.test", Path: "/found"}}}
	// The second call is a cache hit: the same run returned again.
	for range 2 {
		if err := e.RecordRecon(context.Background(), run); err != nil {
			t.Fatal(err)
		}
	}
	if runs, err := st.ListRecon(context.Background()); err != nil || len(runs) != 1 {
		t.Fatalf("stored runs = %d, %v; want 1", len(runs), err)
	}
	e.Close()

	e2, err := New(context.Background(), st, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	if len(e2.Sitemap.Flatten(nil, "")) == 0 {
		t.Fatal("discovered URLs missing from the site map after a restart")
	}
}
