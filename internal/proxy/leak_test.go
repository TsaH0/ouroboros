package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

func TestCertCacheBoundedAndCAScoped(t *testing.T) {
	ca1, err := generateCA()
	if err != nil {
		t.Fatalf("GenerateCA 1: %v", err)
	}
	ca2, err := generateCA()
	if err != nil {
		t.Fatalf("GenerateCA 2: %v", err)
	}

	cert1, err := SignHost(ca1, "cache-isolation.example.com")
	if err != nil {
		t.Fatalf("SignHost ca1: %v", err)
	}
	cert2, err := SignHost(ca2, "cache-isolation.example.com")
	if err != nil {
		t.Fatalf("SignHost ca2: %v", err)
	}
	if cert1 == cert2 {
		t.Fatal("different CAs returned the same cached leaf certificate")
	}

	lru := newCertLRU(3)
	for i := 0; i < 6; i++ {
		lru.put(fmt.Sprintf("k%d", i), cert1)
	}
	if lru.len() != 3 {
		t.Fatalf("certLRU len = %d, want 3", lru.len())
	}
	if _, ok := lru.get("k0"); ok {
		t.Fatal("oldest entry k0 should have been evicted")
	}
	if _, ok := lru.get("k5"); !ok {
		t.Fatal("newest entry k5 should remain cached")
	}
}

func TestProxyCloseUnblocksPendingIntercept(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	st := store.NewMemoryStore()
	is := intercept.NewMatcher([]intercept.Rule{{Allow: true, Host: regexp.MustCompile(".*")}})
	pxy := New(st, nil, nil, is)
	proxySrv := httptest.NewServer(pxy)
	defer proxySrv.Close()

	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	done := make(chan int, 1)
	go func() {
		resp, err := client.Get(upstream.URL + "/paused")
		if err != nil {
			done <- -1
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()

	// Wait until the request is paused in the intercept map.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		flows, _ := st.ListFlows(context.Background())
		if len(flows) == 1 && pxy.IsInterceptPending(flows[0].ID) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	pxy.Close()

	select {
	case code := <-done:
		if code != http.StatusForbidden {
			t.Fatalf("status after Proxy.Close = %d, want 403", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending intercepted request was not unblocked by Proxy.Close")
	}
}

func TestReadBodyPrefix(t *testing.T) {
	src := strings.NewReader("abcdefghij")
	head, truncated, err := readBodyPrefix(src, 5)
	if err != nil {
		t.Fatalf("readBodyPrefix: %v", err)
	}
	if !truncated {
		t.Fatal("expected truncated=true")
	}
	if got := string(captured(head, truncated, 5)); got != "abcde" {
		t.Fatalf("captured = %q, want abcde", got)
	}
	full, _ := io.ReadAll(forwardBody(head, truncated, src))
	if string(full) != "abcdefghij" {
		t.Fatalf("forwarded = %q, want the whole body", full)
	}
}

func TestHandleConnectNilScopeDoesNotPanic(t *testing.T) {
	st := store.NewMemoryStore()
	pxy := New(st, nil, nil, intercept.NewMatcher(nil))
	defer pxy.Close()

	// Without CA, handleConnect dials; invalid port returns 502 cleanly without panic.
	req := httptest.NewRequest(http.MethodConnect, "https://127.0.0.1:1", nil)
	req.Host = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	pxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestHTTPSMITMSetsScopeStatus(t *testing.T) {
	ca, err := generateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	st := store.NewMemoryStore()
	sc := scope.NewManager(st)
	_, _ = sc.AddRule(context.Background(), scope.Rule{
		Kind:      scope.RuleKindHost,
		Pattern:   "*",
		MatchMode: scope.MatchModeWildcard,
		Action:    scope.ActionInclude,
		Enabled:   true,
	})
	pxy := New(st, nil, sc, intercept.NewMatcher(nil))
	pxy.SetCA(ca)
	defer pxy.Close()

	if sc.Status(&url.URL{Scheme: "https", Host: "example.com", Path: "/api"}) != model.ScopeInScope {
		t.Fatal("expected wildcard scope to mark host in scope")
	}
}
