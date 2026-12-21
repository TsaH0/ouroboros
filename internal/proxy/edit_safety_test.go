package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/bus"
	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

// interceptRig pauses every request and answers each one with decide.
func interceptRig(t *testing.T, st store.Store, sc scope.Service, decide func(*Proxy, string)) (*Proxy, *http.Client) {
	t.Helper()
	b := bus.New()
	sub := b.Subscribe(16, bus.Types(msg.InterceptionRequired{}))
	pxy := New(st, b, sc, intercept.NewMatcher([]intercept.Rule{{Allow: true, Host: regexp.MustCompile(".*")}}))
	srv := httptest.NewServer(pxy)
	t.Cleanup(func() { srv.Close(); pxy.Close(); b.Close() })
	go func() {
		for ev := range sub.C {
			decide(pxy, ev.(msg.InterceptionRequired).FlowID)
		}
	}()
	pu, _ := url.Parse(srv.URL)
	return pxy, &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}
}

func hostScope(t *testing.T, host string) *scope.Manager {
	t.Helper()
	sc := scope.NewManager(nil)
	if _, err := sc.AddRule(context.Background(), scope.Rule{Kind: scope.RuleKindHost, Pattern: host,
		MatchMode: scope.MatchModeLiteral, Action: scope.ActionInclude, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	return sc
}

// Editing the URL of a paused request could point it at a host outside the
// authorized scope; Repeater refuses that but the proxy did not.
func TestInterceptEditCannotRetargetOutOfScope(t *testing.T) {
	var hits atomic.Int32
	out := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer out.Close()
	outURL := strings.Replace(out.URL, "127.0.0.1", "localhost", 1)

	st := store.NewMemoryStore()
	_, client := interceptRig(t, st, hostScope(t, "127.0.0.1"), func(p *Proxy, id string) {
		p.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: id, Edited: &msg.EditedRequest{URL: outURL}})
	})
	resp, err := client.Get(out.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("status %d, %d requests reached the out-of-scope host", resp.StatusCode, hits.Load())
	}
	f := waitFlow(t, st, func(f *model.Flow) bool { return f.State == model.FlowFailed })
	if !strings.Contains(f.Error, "scope") {
		t.Fatalf("flow error %q does not explain the refusal", f.Error)
	}
}

func TestResolveEditedURL(t *testing.T) {
	sc := hostScope(t, "in.test")
	in, _ := url.Parse("https://in.test/a")
	outside, _ := url.Parse("http://out.test/a")
	for _, tc := range []struct {
		name string
		base *url.URL
		raw  string
		want string // "" = refused
	}{
		{"same host", in, "https://in.test/b?x=1", "https://in.test/b?x=1"},
		{"relative path", in, "/b?x=1", "https://in.test/b?x=1"},
		{"out of scope host", in, "https://out.test/", ""},
		{"path edit on a request already out of scope", outside, "http://out.test/b", "http://out.test/b"},
		{"other out of scope host", outside, "http://third.test/", ""},
		{"unparsable", in, "https://in.test/%zz", ""},
		{"unsupported scheme", in, "file://in.test/etc/passwd", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := ResolveEditedURL(sc, tc.base, tc.raw)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("accepted %q as %s", tc.raw, u)
				}
				return
			}
			if err != nil || u.String() != tc.want {
				t.Fatalf("got %v, %v; want %s", u, err, tc.want)
			}
		})
	}
}

// A header-only edit of a request whose body exceeded the capture limit must
// still stream the whole body, and the flow must say the capture is partial.
func TestHeaderEditKeepsBodyBeyondCaptureLimit(t *testing.T) {
	upstream := httptest.NewServer(largeBodyHandler("ok"))
	defer upstream.Close()
	st := store.NewMemoryStore()
	pxy, client := interceptRig(t, st, nil, func(p *Proxy, id string) {
		p.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: id, Edited: &msg.EditedRequest{Method: "POST",
			Headers: map[string][]string{"X-Edited": {"1"}, "Content-Length": {"3"}}}})
	})
	pxy.maxBodyBytes = testCaptureLimit
	checkLargeExchange(t, client, upstream.URL+"/x", strings.Repeat("q", 100)+"REQ-TAIL", "ok")
	f := waitFlow(t, st, func(f *model.Flow) bool { return f.State == model.FlowCompleted })
	if !f.HasTag(model.TagRequestTruncated) || f.HasTag(model.TagResponseTruncated) {
		t.Fatalf("tags = %v, want only the request marked truncated", f.Tags)
	}
}

// A decision sent the instant the event is published must not be lost: the
// request would then hang until the five-minute safety timeout.
func TestImmediateInterceptDecisionIsNotLost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer upstream.Close()
	_, client := interceptRig(t, store.NewMemoryStore(), nil, func(p *Proxy, id string) {
		if !p.IsInterceptPending(id) {
			t.Errorf("flow %s announced before it could be answered", id)
		}
		p.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: id})
	})
	for range 50 {
		resp, err := client.Get(upstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
}

// Random IDs within one millisecond listed WebSocket frames out of order.
func TestIDsSortInCreationOrder(t *testing.T) {
	prev := NewID()
	for range 10_000 {
		id := NewID()
		if id <= prev {
			t.Fatalf("%s was created after %s but sorts before it", id, prev)
		}
		prev = id
	}
}

type failingStore struct{ *store.MemoryStore }

func (failingStore) SaveFlow(context.Context, *model.Flow) error { return errors.New("disk full") }

// Traffic keeps flowing when it cannot be recorded, but the loss is reported.
func TestSaveFailureIsLogged(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer upstream.Close()
	pxy := New(failingStore{store.NewMemoryStore()}, nil, nil, nil)
	defer pxy.Close()
	logged := make(chan string, 4)
	pxy.SetLogf(func(format string, args ...any) { logged <- strings.TrimSpace(format) + errText(args) })
	srv := httptest.NewServer(pxy)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}).Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	if got := mustRead(resp.Body); got != "ok" {
		t.Fatalf("body %q", got)
	}
	select {
	case line := <-logged:
		if !strings.Contains(line, "disk full") {
			t.Fatalf("log line %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("store failure was not logged")
	}
}

func errText(args []any) string {
	for _, a := range args {
		if err, ok := a.(error); ok {
			return " " + err.Error()
		}
	}
	return ""
}
