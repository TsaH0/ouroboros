package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/fuzzer"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

func fuzzEngine(t *testing.T, hosts ...string) *Engine {
	t.Helper()
	e, err := New(context.Background(), store.NewMemoryStore(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	for _, h := range hosts {
		if _, err := e.Scope.AddRuleInMemory(scope.Rule{Kind: scope.RuleKindHost, Pattern: h, MatchMode: scope.MatchModeLiteral,
			Action: scope.ActionInclude, Enabled: true, Priority: 10}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func fuzzConfig(t *testing.T, rawURL string, payloads ...string) fuzzer.Config {
	t.Helper()
	tpl, err := fuzzer.ParseTemplate(repeater.Edits{Method: "GET", URL: rawURL, FollowRedirects: true})
	if err != nil {
		t.Fatal(err)
	}
	return fuzzer.Config{Template: tpl, Payloads: payloads, Rate: fuzzer.MaxRate}
}

func TestFuzzerNeedsARuleForTheHost(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	e := fuzzEngine(t) // only the default rule for every host
	if _, err := e.StartFuzz(fuzzConfig(t, srv.URL+"/?q=§1§", "2"), false); !errors.Is(err, ErrHostNotNamed) {
		t.Fatalf("err = %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("requests were sent")
	}
}

// localhost and 127.0.0.1 are the same server but two hosts to the scope.
func TestFuzzerNeverLeavesTheNamedHost(t *testing.T) {
	var outside atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "localhost") {
			outside.Add(1)
			return
		}
		if r.URL.Query().Get("q") == "redirect" {
			u := *r.URL
			u.Scheme, u.Host, u.RawQuery = "http", strings.Replace(r.Host, "127.0.0.1", "localhost", 1), ""
			http.Redirect(w, r, u.String(), http.StatusFound)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	e := fuzzEngine(t, "127.0.0.1")

	a, err := e.StartFuzz(fuzzConfig(t, srv.URL+"/?q=§1§", "redirect"), false)
	if err != nil {
		t.Fatal(err)
	}
	<-a.Done()
	if rs := a.Results(0); len(rs) != 1 || rs[0].Status != http.StatusFound {
		t.Fatalf("redirect: %+v", rs)
	}

	a, err = e.StartFuzz(fuzzConfig(t, "http://§127.0.0.1§:"+u.Port()+"/", "localhost"), false)
	if err != nil {
		t.Fatal(err)
	}
	<-a.Done()
	if rs := a.Results(0); len(rs) != 1 || !strings.Contains(rs[0].Err, "out of scope") {
		t.Fatalf("host payload: %+v", rs)
	}
	if outside.Load() != 0 {
		t.Fatalf("%d requests left the named host", outside.Load())
	}
	if flows, _ := e.Store.ListFlows(context.Background()); len(flows) != 0 {
		t.Fatalf("%d fuzzer flows were recorded without being asked for", len(flows))
	}
}

func TestOneAttackAtATimeAndCloseStopsIt(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	e := fuzzEngine(t, "127.0.0.1")
	cfg := fuzzConfig(t, srv.URL+"/?q=§1§", strings.Split(strings.Repeat("x,", 5000), ",")...)
	a, err := e.StartFuzz(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.StartFuzz(cfg, false); !errors.Is(err, ErrAttackRunning) {
		t.Fatalf("err = %v", err)
	}
	e.Close()
	if s := a.Status().State; s != fuzzer.Stopped {
		t.Fatalf("state %s after Close", s)
	}
	n := hits.Load()
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != n {
		t.Fatal("requests after Close")
	}
	if _, err := e.StartFuzz(cfg, false); err == nil {
		t.Fatal("a closed engine started an attack")
	}
}
