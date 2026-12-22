package session

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/proxy"
)

func request(ctx context.Context, h *Handler) (string, error) {
	u, _ := url.Parse("https://api.example.com/")
	r := &proxy.Request{Method: "GET", URL: u, Header: http.Header{}}
	err := h.Apply(ctx, r)
	return r.Header.Get("X-Token"), err
}

// slowMacro answers tok1, tok2, … and blocks each call until release closes.
func slowMacro(t *testing.T, ttl time.Duration) (h *Handler, calls *atomic.Int32, release chan struct{}) {
	t.Helper()
	calls, release = new(atomic.Int32), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		<-release
		fmt.Fprintf(w, "token=tok%d", n)
	}))
	t.Cleanup(srv.Close)
	h = New(nil)
	if err := h.Set([]Rule{{Name: "t", Enabled: true, MacroURL: srv.URL, Extract: `token=(\w+)`, Target: "header:X-Token", TTL: ttl}}); err != nil {
		t.Fatal(err)
	}
	return h, calls, release
}

func waitCalls(t *testing.T, calls *atomic.Int32, n int32) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); calls.Load() < n; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("macro ran %d times, want %d", calls.Load(), n)
		}
	}
}

// Every request that met an expired value ran the login macro, which can
// invalidate single-use refresh tokens.
func TestConcurrentRequestsShareOneMacroRun(t *testing.T) {
	h, calls, release := slowMacro(t, time.Minute)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if v, err := request(context.Background(), h); err != nil || v != "tok1" {
				t.Errorf("got %q, %v", v, err)
			}
		})
	}
	waitCalls(t, calls, 1)
	time.Sleep(50 * time.Millisecond) // let the others arrive while it runs
	close(release)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("macro ran %d times, want 1", n)
	}
}

// Without a TTL every request needs its own value.
func TestZeroTTLIsNeverShared(t *testing.T) {
	h, calls, release := slowMacro(t, 0)
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { _, _ = request(context.Background(), h) })
	}
	waitCalls(t, calls, 3)
	close(release)
	wg.Wait()
}

// The request that started the macro may be cancelled while others wait.
func TestCancelledRequestDoesNotFailTheOthers(t *testing.T) {
	h, calls, release := slowMacro(t, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := request(ctx, h); first <- err }()
	waitCalls(t, calls, 1)
	second := make(chan string, 1)
	go func() { v, _ := request(context.Background(), h); second <- v }()
	cancel()
	select {
	case err := <-first:
		if err == nil {
			t.Error("the cancelled request got a value")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the cancelled request is still waiting")
	}
	close(release)
	if v := <-second; v != "tok1" {
		t.Fatalf("got %q", v)
	}
}

// A macro still running when the rules change must not fill the new cache.
func TestRulesChangedDuringAMacroRun(t *testing.T) {
	h, calls, release := slowMacro(t, time.Minute)
	done := make(chan struct{})
	go func() { _, _ = request(context.Background(), h); close(done) }()
	waitCalls(t, calls, 1)
	if err := h.Set(h.Rules()); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	if v, err := request(context.Background(), h); err != nil || v != "tok2" {
		t.Fatalf("got %q, %v, want a value from the new rules", v, err)
	}
}
