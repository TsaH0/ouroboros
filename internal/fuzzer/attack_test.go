package fuzzer

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
)

func answer(status int, body string) (*repeater.Result, error) {
	m := &model.Message{StatusCode: status, HTTPVersion: "HTTP/1.1", Body: []byte(body)}
	return &repeater.Result{Response: m, Flow: &model.Flow{Request: &model.Message{}, Response: m}}, nil
}

func q(e repeater.Edits) string { u, _ := url.Parse(e.URL); return u.Query().Get("q") }

func start(t *testing.T, send Sender, cfg Config) *Attack {
	t.Helper()
	if cfg.Template == nil {
		cfg.Template = parse(t, repeater.Edits{Method: "GET", URL: "https://h/?q=§orig§"})
	}
	if cfg.Rate == 0 {
		cfg.Rate = MaxRate
	}
	a, err := Start(context.Background(), send, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Stop)
	return a
}

func waitDone(t *testing.T, a *Attack) {
	t.Helper()
	select {
	case <-a.Done():
	case <-time.After(10 * time.Second):
		t.Fatalf("still %+v", a.Status())
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out waiting: " + what)
		}
	}
}

func words(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.Repeat("w", i+1)
	}
	return out
}

func TestAttackReportsWhatDiffers(t *testing.T) {
	var n atomic.Int64
	send := func(_ context.Context, e repeater.Edits) (*repeater.Result, error) {
		n.Add(1)
		switch p := q(e); p {
		case "admin":
			return answer(302, "")
		case "long":
			return answer(200, "results for long: and a database error id=77")
		case "down":
			return nil, errors.New("connection refused")
		default: // reflects the payload twice
			return answer(200, "results for "+p+": "+p)
		}
	}
	a := start(t, send, Config{Payloads: []string{"x", "a much longer one", "admin", "long", "down"}, Grep: regexp.MustCompile(`error id=(\d+)`)})
	waitDone(t, a)
	if st := a.Status(); st.State != Done || st.Results != 5 || st.Errors != 1 || st.Diffs != 2 || n.Load() != 5+baselineSends {
		t.Fatalf("%+v after %d requests", st, n.Load())
	}
	rs := a.Results(0)
	slices.SortFunc(rs, func(x, y Result) int { return x.Index - y.Index })
	for i, want := range []Difference{0, 0, DiffStatus | DiffLength, DiffLength | DiffGrep, 0} {
		if rs[i].Diff != want {
			t.Errorf("%q: diff %b, want %b", rs[i].Payload, rs[i].Diff, want)
		}
	}
	if rs[3].Match != "77" || rs[4].Err == "" {
		t.Errorf("%+v %+v", rs[3], rs[4])
	}
	if f, ok := a.Flow(rs[2]); !ok || f.Response.StatusCode != 302 {
		t.Error("the response was not kept")
	}
	if len(a.Results(5)) != 0 || len(a.Results(3)) != 2 {
		t.Error("Results must return only what is new")
	}
}

// A page that varies on its own must not make every row stand out.
func TestBaselineLearnsNaturalVariation(t *testing.T) {
	var n atomic.Int64
	a := start(t, func(context.Context, repeater.Edits) (*repeater.Result, error) {
		return answer(200, strings.Repeat("t", 100+int(n.Add(1)%3)))
	}, Config{Payloads: words(30)})
	waitDone(t, a)
	if st := a.Status(); st.Diffs != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestWorkersAndRateAreBounded(t *testing.T) {
	var now, peak, total atomic.Int64
	a := start(t, func(context.Context, repeater.Edits) (*repeater.Result, error) {
		c := now.Add(1)
		for p := peak.Load(); c > p && !peak.CompareAndSwap(p, c); p = peak.Load() {
		}
		total.Add(1)
		time.Sleep(20 * time.Millisecond)
		now.Add(-1)
		return answer(200, "")
	}, Config{Payloads: words(40), Workers: 4})
	waitDone(t, a)
	if peak.Load() != 4 {
		t.Errorf("%d requests at once, want 4", peak.Load())
	}

	total.Store(0)
	begin := time.Now()
	a = start(t, func(context.Context, repeater.Edits) (*repeater.Result, error) {
		total.Add(1)
		return answer(200, "")
	}, Config{Payloads: words(500), Workers: 32, Rate: 100})
	time.Sleep(400 * time.Millisecond)
	a.Stop()
	if got, limit := total.Load(), int64(time.Since(begin).Seconds()*100)+2; got > limit || got < 5 {
		t.Errorf("%d requests in %s at 100/s", got, time.Since(begin))
	}
}

func TestPauseResumeAndStop(t *testing.T) {
	var sent, cancelled atomic.Int64
	var block atomic.Bool
	a := start(t, func(ctx context.Context, _ repeater.Edits) (*repeater.Result, error) {
		sent.Add(1)
		if block.Load() {
			<-ctx.Done()
			cancelled.Add(1)
			return nil, ctx.Err()
		}
		return answer(200, "")
	}, Config{Payloads: words(1000), Workers: 3})
	eventually(t, "first results", func() bool { return a.Status().Results > 3 })
	a.Pause()
	time.Sleep(30 * time.Millisecond) // requests already sent may finish
	before := sent.Load()
	time.Sleep(100 * time.Millisecond)
	if st := a.Status(); st.State != Paused || sent.Load() != before {
		t.Fatalf("%+v, %d requests while paused", st, sent.Load()-before)
	}
	a.Resume()
	eventually(t, "more results", func() bool { return sent.Load() > before+3 })
	block.Store(true)
	eventually(t, "busy workers", func() bool { return sent.Load() > before+6 })
	results := a.Status().Results
	a.Stop()
	if st := a.Status(); st.State != Stopped || cancelled.Load() == 0 || st.Errors != 0 || st.Results < results {
		t.Fatalf("%+v, %d cancelled", st, cancelled.Load())
	}
	after := sent.Load()
	a.Resume() // must not revive it
	time.Sleep(20 * time.Millisecond)
	if sent.Load() != after || a.Status().State != Stopped {
		t.Fatal("requests after Stop")
	}
}

func TestStopWhilePaused(t *testing.T) {
	a := start(t, func(context.Context, repeater.Edits) (*repeater.Result, error) { return answer(200, "") }, Config{Payloads: words(500), Rate: 50})
	a.Pause()
	done := make(chan struct{})
	go func() { a.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop hangs on a paused attack")
	}
}

func TestDeadTargetPausesTheAttack(t *testing.T) {
	var up atomic.Bool
	up.Store(true)
	var sent atomic.Int64
	a := start(t, func(context.Context, repeater.Edits) (*repeater.Result, error) {
		if sent.Add(1) > baselineSends && !up.Load() {
			return nil, errors.New("connection refused")
		}
		return answer(200, "")
	}, Config{Payloads: words(200), Workers: 1})
	eventually(t, "the baseline", func() bool { return a.Status().Results > 0 })
	up.Store(false)
	eventually(t, "the pause", func() bool { return a.Status().State == Paused })
	if st := a.Status(); !strings.Contains(st.Reason, "connection refused") || st.Errors > maxFailures+1 {
		t.Fatalf("%+v", st)
	}
	up.Store(true)
	a.Resume()
	waitDone(t, a)
	if st := a.Status(); st.State != Done || st.Results != 200 {
		t.Fatalf("%+v", st)
	}
}

func TestFailedBaselineSendsNoPayload(t *testing.T) {
	var sent atomic.Int64
	a := start(t, func(context.Context, repeater.Edits) (*repeater.Result, error) {
		sent.Add(1)
		return nil, repeater.ErrOutOfScope
	}, Config{Payloads: words(9)})
	waitDone(t, a)
	if st := a.Status(); st.State != Failed || sent.Load() != 1 || st.Reason == "" {
		t.Fatalf("%+v after %d requests", st, sent.Load())
	}
}

func TestSlowAnswersAndTimeouts(t *testing.T) {
	a := start(t, func(ctx context.Context, e repeater.Edits) (*repeater.Result, error) {
		if q(e) == "hang" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		res, err := answer(200, "")
		if res.Timing.Total = 10 * time.Millisecond; q(e) == "sleep(5)" {
			res.Timing.Total = 5 * time.Second
		}
		return res, err
	}, Config{Payloads: []string{"hang", "sleep(5)", "x"}, Timeout: 50 * time.Millisecond, Workers: 1})
	waitDone(t, a)
	rs := a.Results(0)
	if len(rs) != 3 || !strings.Contains(rs[0].Err, "no answer") || rs[1].Diff != DiffSlow || rs[2].Diff != 0 {
		t.Fatalf("%+v", rs)
	}
}

func TestKeptResponsesAreBounded(t *testing.T) {
	const size = 1 << 20
	a := &Attack{kept: map[int]*model.Flow{}, cfg: Config{Template: parse(t, repeater.Edits{URL: "https://h/?q=§1§"})}}
	body := make([]byte, size) // shared: only the accounting matters
	add := func(i int, d Difference) {
		a.record(Result{Index: i, Payload: "p", Diff: d}, &model.Flow{Request: &model.Message{}, Response: &model.Message{Body: body}}, false)
	}
	for i := range 100 {
		add(i, 0)
	}
	for i := 100; i < 120; i++ {
		add(i, DiffStatus)
	}
	if a.bytes > maxKeptBytes {
		t.Fatalf("%d bytes kept", a.bytes)
	}
	if _, ok := a.Flow(Result{Index: 119}); !ok {
		t.Error("a response that differs was dropped for ones that do not")
	}
	f, ok := a.Flow(Result{Index: 0, Payload: "p"})
	if ok || f == nil || f.Request.URL != "https://h/?q=p" {
		t.Errorf("a dropped response must still offer its request: %+v", f)
	}
}

func TestConfigLimits(t *testing.T) {
	tpl := parse(t, repeater.Edits{URL: "https://h/§1§"})
	for name, c := range map[string]Config{
		"no template": {Payloads: words(1)}, "no payloads": {Template: tpl},
		"workers": {Template: tpl, Payloads: words(1), Workers: MaxWorkers + 1},
		"rate":    {Template: tpl, Payloads: words(1), Rate: MaxRate + 1},
		"many":    {Template: tpl, Payloads: make([]string, MaxPayloads+1)},
	} {
		if _, err := Start(context.Background(), nil, c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSnapshotsDuringAnAttack(t *testing.T) {
	a := start(t, func(context.Context, repeater.Edits) (*repeater.Result, error) { return answer(200, "x") }, Config{Payloads: words(100), Workers: 8})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for a.Status().State.Active() {
				for _, r := range a.Results(0) {
					a.Flow(r)
				}
				a.Baseline()
				a.Pause()
				a.Resume()
			}
		})
	}
	waitDone(t, a)
	wg.Wait()
	if n := len(a.Results(0)); n != 100 {
		t.Fatalf("%d results", n)
	}
}
