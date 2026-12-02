package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

func TestInterceptForward(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "forwarded")
	}))
	defer upstream.Close()

	flowStore := store.NewMemoryStore()
	scopeMgr := scope.NewManager(nil)
	scopeMgr.AddRule(context.Background(), scope.Rule{
		Kind: scope.RuleKindHost, Pattern: "*", MatchMode: scope.MatchModeWildcard,
		Action: scope.ActionInclude, Enabled: true, Priority: 0,
	})
	is := intercept.NewMatcher([]intercept.Rule{
		{Allow: true, Host: regexp.MustCompile(`.*`)},
	})

	pxy := New(flowStore, nil, scopeMgr, is)
	pxy.transport = http.DefaultTransport

	proxyServer := httptest.NewServer(pxy)
	defer proxyServer.Close()

	proxyURL, _ := url.Parse(proxyServer.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	// The flow should be intercepted. We need to unblock it.
	go func() {
		time.Sleep(100 * time.Millisecond)
		flows, _ := flowStore.ListFlows(context.Background())
		for _, f := range flows {
			if f.State == "intercepted" {
				pxy.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: f.ID})
				return
			}
		}
	}()

	resp, err := client.Get(upstream.URL + "/test")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if string(body) != "forwarded" {
		t.Fatalf("body = %q, want %q", body, "forwarded")
	}
}

func TestInterceptDrop(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "should not reach")
	}))
	defer upstream.Close()

	flowStore := store.NewMemoryStore()
	scopeMgr := scope.NewManager(nil)
	scopeMgr.AddRule(context.Background(), scope.Rule{
		Kind: scope.RuleKindHost, Pattern: "*", MatchMode: scope.MatchModeWildcard,
		Action: scope.ActionInclude, Enabled: true, Priority: 0,
	})
	is := intercept.NewMatcher([]intercept.Rule{
		{Allow: true, Host: regexp.MustCompile(`.*`)},
	})

	pxy := New(flowStore, nil, scopeMgr, is)
	pxy.transport = http.DefaultTransport

	proxyServer := httptest.NewServer(pxy)
	defer proxyServer.Close()

	proxyURL, _ := url.Parse(proxyServer.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	go func() {
		time.Sleep(100 * time.Millisecond)
		flows, _ := flowStore.ListFlows(context.Background())
		for _, f := range flows {
			if f.State == "intercepted" {
				pxy.HandleInterceptCommandDrop(msg.DropInterceptedFlow{FlowID: f.ID})
				return
			}
		}
	}()

	resp, err := client.Get(upstream.URL + "/test")
	if err != nil {
		t.Fatalf("unexpected connection error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 Forbidden for dropped flow", resp.StatusCode)
	}
}

// waitForIntercepted polls until a flow is paused waiting for a decision.
// It is called from a helper goroutine, so it reports instead of failing.
func waitForIntercepted(pxy *Proxy, st store.Store) (string, bool) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		flows, _ := st.ListFlows(context.Background())
		for _, f := range flows {
			if f.State == "intercepted" && pxy.IsInterceptPending(f.ID) {
				return f.ID, true
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return "", false
}

func TestInterceptForwardWithEditedBodyOfDifferentLength(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		io.WriteString(w, "got:"+string(b))
	}))
	defer upstream.Close()

	flowStore := store.NewMemoryStore()
	is := intercept.NewMatcher([]intercept.Rule{{Allow: true, Host: regexp.MustCompile(`.*`)}})
	pxy := New(flowStore, nil, nil, is)
	pxy.transport = http.DefaultTransport
	proxyServer := httptest.NewServer(pxy)
	defer proxyServer.Close()
	proxyURL, _ := url.Parse(proxyServer.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}

	const edited = "a much longer edited body"
	go func() {
		id, ok := waitForIntercepted(pxy, flowStore)
		if !ok {
			t.Error("no flow was intercepted")
			return
		}
		pxy.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: id, Edited: &msg.EditedRequest{Body: []byte(edited)}})
	}()

	resp, err := client.Post(upstream.URL+"/x", "text/plain", strings.NewReader("short"))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "got:"+edited {
		t.Fatalf("status=%d body=%q, want 200 %q", resp.StatusCode, body, "got:"+edited)
	}
}

// Toggling intercept from the UI goroutine while requests are in flight
// must be race-free (run with -race).
func TestSetInterceptServiceDuringTraffic(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer upstream.Close()

	pxy := New(store.NewMemoryStore(), nil, nil, intercept.NewMatcher(nil))
	pxy.transport = http.DefaultTransport
	proxyServer := httptest.NewServer(pxy)
	defer proxyServer.Close()
	proxyURL, _ := url.Parse(proxyServer.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			pxy.SetInterceptService(intercept.NewMatcher(nil))
		}
	}()
	for i := 0; i < 20; i++ {
		resp, err := client.Get(upstream.URL)
		if err != nil {
			t.Fatalf("GET %d: %v", i, err)
		}
		resp.Body.Close()
	}
	<-done
}
