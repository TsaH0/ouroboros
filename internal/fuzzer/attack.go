package fuzzer

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/TsaH0/ouroboros/internal/httpenc"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
)

const (
	MaxWorkers     = 32
	MaxRate        = 500 // requests per second
	DefaultWorkers = 5
	DefaultRate    = 10

	baselineSends = 3
	// maxFailures in a row pause the attack: the target is probably down, or
	// blocking us, and more requests help nobody.
	maxFailures = 20
	// maxKeptBytes bounds the responses kept for viewing.
	maxKeptBytes   = 64 << 20
	defaultTimeout = 15 * time.Second
)

// Sender sends one request. It must refuse targets that are not allowed and be
// safe for concurrent use.
type Sender func(ctx context.Context, e repeater.Edits) (*repeater.Result, error)

// Config describes an attack.
type Config struct {
	Template *Template
	Payloads []string
	Raw      bool           // do not percent-encode payloads
	Workers  int            // requests in flight; 0 = DefaultWorkers
	Rate     int            // requests per second; 0 = DefaultRate
	Timeout  time.Duration  // per request; 0 = 15 s
	Grep     *regexp.Regexp // searched in response headers and body; may be nil
}

func (c *Config) normalize() error {
	switch {
	case c.Template == nil:
		return errors.New("no position is marked")
	case len(c.Payloads) == 0:
		return errors.New("there are no payloads")
	case len(c.Payloads) > MaxPayloads:
		return fmt.Errorf("more than %d payloads", MaxPayloads)
	case c.Workers < 0 || c.Workers > MaxWorkers:
		return fmt.Errorf("workers must be 1-%d", MaxWorkers)
	case c.Rate < 0 || c.Rate > MaxRate:
		return fmt.Errorf("rate must be 1-%d per second", MaxRate)
	}
	if c.Workers == 0 {
		c.Workers = DefaultWorkers
	}
	if c.Rate == 0 {
		c.Rate = DefaultRate
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultTimeout
	}
	return nil
}

// Result is the outcome of one payload.
type Result struct {
	Index     int // position in Config.Payloads
	Payload   string
	Status    int
	Length    int  // response body bytes, decompressed
	Truncated bool // the body was longer than was read
	Time      time.Duration
	Matched   bool
	Match     string // first capture group of the grep pattern, or the match
	Diff      Difference
	Err       string
}

// Interesting reports whether the response differs from the baseline.
func (r Result) Interesting() bool { return r.Diff != 0 }

// State is the state of an attack.
type State string

const (
	Running State = "running"
	Paused  State = "paused"
	Done    State = "done"    // every payload was tried
	Stopped State = "stopped" // stopped by the user
	Failed  State = "failed"  // the baseline could not be sent
)

// Active reports whether the attack may still send requests.
func (s State) Active() bool { return s == Running || s == Paused }

// Status is a snapshot of the progress.
type Status struct {
	State   State
	Reason  string // why it paused or failed
	Total   int
	Results int
	Errors  int
	Diffs   int
}

// Attack is a started attack. Its methods are safe for concurrent use.
type Attack struct {
	cfg    Config
	send   Sender
	cancel context.CancelFunc
	done   chan struct{}

	mu       sync.Mutex
	state    State
	reason   string
	gate     chan struct{} // closed while running, open while paused
	results  []Result      // in the order they finished
	errors   int
	diffs    int
	failures int // in a row
	baseline Baseline
	baseFlow *model.Flow
	kept     map[int]*model.Flow // by Result.Index
	plain    []int               // kept flows that look like the baseline, oldest first
	bytes    int
}

// Start validates cfg and starts sending in the background until every payload
// is tried, Stop is called or ctx ends.
func Start(ctx context.Context, send Sender, cfg Config) (*Attack, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	a := &Attack{cfg: cfg, send: send, cancel: cancel, done: make(chan struct{}),
		state: Running, gate: make(chan struct{}), kept: map[int]*model.Flow{}}
	close(a.gate)
	a.baseline.original = cfg.Template.Original
	go a.run(ctx)
	return a, nil
}

// run is the dispatcher. It hands out payloads no faster than the rate, over a
// channel without a buffer: when every worker is busy it waits, so a slow
// target slows the attack down instead of piling up requests.
func (a *Attack) run(ctx context.Context) {
	defer close(a.done)
	defer a.cancel()
	tick := time.NewTicker(time.Second / time.Duration(a.cfg.Rate))
	defer tick.Stop()

	if err := a.sendBaseline(ctx, tick.C); err != nil {
		if ctx.Err() != nil {
			a.finish(Stopped, "")
		} else {
			a.finish(Failed, "the unmodified request failed: "+err.Error())
		}
		return
	}

	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(a.cfg.Workers, len(a.cfg.Payloads)) {
		workers.Go(func() {
			for i := range jobs {
				a.try(ctx, i)
			}
		})
	}
	for i := range a.cfg.Payloads {
		if a.turn(ctx, tick.C) != nil {
			break
		}
		select {
		case jobs <- i:
		case <-ctx.Done():
		}
	}
	close(jobs)
	workers.Wait()
	if ctx.Err() != nil {
		a.finish(Stopped, "")
		return
	}
	a.finish(Done, "")
}

// turn waits until the attack runs and the rate allows another request.
func (a *Attack) turn(ctx context.Context, tick <-chan time.Time) error {
	if err := a.whileOpen(ctx); err != nil {
		return err
	}
	select {
	case <-tick:
		return a.whileOpen(ctx) // it may have been paused meanwhile
	case <-ctx.Done():
		return ctx.Err()
	}
}

// whileOpen returns once the attack is not paused.
func (a *Attack) whileOpen(ctx context.Context) error {
	for {
		a.mu.Lock()
		gate := a.gate
		a.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-gate:
			a.mu.Lock()
			current := gate == a.gate
			a.mu.Unlock()
			if current {
				return ctx.Err()
			}
		}
	}
}

func (a *Attack) sendBaseline(ctx context.Context, tick <-chan time.Time) error {
	for range baselineSends {
		if err := a.turn(ctx, tick); err != nil {
			return err
		}
		res, err := a.request(ctx, a.cfg.Template.Baseline())
		if err != nil {
			return err
		}
		body := decodedBody(res.Response)
		matched, _ := a.grep(res.Response, body)
		a.mu.Lock()
		a.baseline.add(res.Response.StatusCode, len(body), res.Timing.Total, matched)
		a.baseFlow = res.Flow
		a.mu.Unlock()
	}
	return nil
}

func (a *Attack) request(ctx context.Context, e repeater.Edits) (*repeater.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	res, err := a.send(ctx, e)
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, fmt.Errorf("no answer within %s", a.cfg.Timeout)
	}
	return res, err
}

// try sends payload i and records what came back.
func (a *Attack) try(ctx context.Context, i int) {
	r := Result{Index: i, Payload: a.cfg.Payloads[i]}
	edits, err := a.cfg.Template.Render(r.Payload, a.cfg.Raw)
	if err != nil { // nothing was sent, so it says nothing about the target
		r.Err = err.Error()
		a.record(r, nil, false)
		return
	}
	if a.whileOpen(ctx) != nil {
		return
	}
	res, err := a.request(ctx, edits)
	if ctx.Err() != nil {
		return // stopped: the outcome is ours, not the target's
	}
	if err != nil {
		r.Err = err.Error()
		a.record(r, nil, true)
		return
	}
	body := decodedBody(res.Response)
	r.Status, r.Length, r.Time = res.Response.StatusCode, len(body), res.Timing.Total
	r.Truncated = res.Flow.HasTag(model.TagResponseTruncated)
	r.Matched, r.Match = a.grep(res.Response, body)
	r.Diff = a.baseline.compare(r.Status, body, r.Payload, r.Time, r.Matched)
	a.record(r, res.Flow, false)
}

const (
	maxMatch   = 200     // bytes a grep pattern extracts
	maxDecoded = 4 << 20 // bytes of a decompressed body
)

// decodedBody returns the decompressed body, so that lengths and searches are
// about the page and not about how well it compressed.
func decodedBody(m *model.Message) []byte {
	if b, _, err := httpenc.Decode(m.Headers, m.Body, maxDecoded); err == nil {
		return b
	}
	return m.Body
}

// grep searches the headers and body of a response.
func (a *Attack) grep(m *model.Message, body []byte) (bool, string) {
	if a.cfg.Grep == nil {
		return false, ""
	}
	page := model.Message{StatusCode: m.StatusCode, HTTPVersion: m.HTTPVersion, Headers: m.Headers, Body: body}
	found := a.cfg.Grep.FindSubmatch(page.WireBytes(false))
	if found == nil {
		return false, ""
	}
	text := found[0]
	if len(found) > 1 {
		text = found[1]
	}
	return true, string(text[:min(len(text), maxMatch)])
}

func (a *Attack) record(r Result, f *model.Flow, failed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.results = append(a.results, r)
	if r.Err != "" {
		a.errors++
	}
	if r.Interesting() {
		a.diffs++
	}
	a.keep(r, f)
	if !failed {
		if r.Err == "" {
			a.failures = 0
		}
		return
	}
	if a.failures++; a.failures >= maxFailures && a.state == Running {
		a.pause(fmt.Sprintf("%d requests in a row failed: %s", a.failures, r.Err))
	}
}

// keep holds on to f for viewing. When the budget is used up, responses that
// look like the baseline make room for ones that do not.
func (a *Attack) keep(r Result, f *model.Flow) {
	if f == nil {
		return
	}
	size := flowSize(f)
	for a.bytes+size > maxKeptBytes && r.Interesting() && len(a.plain) > 0 {
		old := a.plain[0]
		a.plain = a.plain[1:]
		a.bytes -= flowSize(a.kept[old])
		delete(a.kept, old)
	}
	if a.bytes+size > maxKeptBytes {
		return
	}
	a.kept[r.Index] = f
	a.bytes += size
	if !r.Interesting() {
		a.plain = append(a.plain, r.Index)
	}
}

// flowSize estimates the memory of f: its bodies and a share for the rest.
func flowSize(f *model.Flow) int {
	return 4096 + len(f.Request.Body) + len(f.Response.Body)
}

func (a *Attack) finish(s State, reason string) {
	a.mu.Lock()
	a.state, a.reason = s, reason
	a.mu.Unlock()
}

func (a *Attack) pause(reason string) {
	a.state, a.reason, a.gate = Paused, reason, make(chan struct{})
}

// Pause stops new requests. Those already sent still finish.
func (a *Attack) Pause() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == Running {
		a.pause("")
	}
}

// Resume continues a paused attack.
func (a *Attack) Resume() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == Paused {
		a.state, a.reason, a.failures = Running, "", 0
		close(a.gate)
	}
}

// Stop ends the attack, cancels requests in flight and waits for the workers.
func (a *Attack) Stop() {
	a.cancel()
	<-a.done
}

// Done is closed when the attack has ended.
func (a *Attack) Done() <-chan struct{} { return a.done }

// Status returns the progress.
func (a *Attack) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return Status{State: a.state, Reason: a.reason, Total: len(a.cfg.Payloads),
		Results: len(a.results), Errors: a.errors, Diffs: a.diffs}
}

// Results returns the results from the n-th finished one on, so that a caller
// can fetch only what is new.
func (a *Attack) Results(n int) []Result {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n >= len(a.results) {
		return nil
	}
	return slices.Clone(a.results[n:])
}

// Baseline returns what the unmodified request returned, and the last such
// flow; it is nil until that was sent.
func (a *Attack) Baseline() (Baseline, *model.Flow) {
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.baseline
	b.Statuses = slices.Clone(b.Statuses)
	return b, a.baseFlow
}

// Flow returns the exchange of a result. When it was not kept, only the request
// is filled in, and complete is false.
func (a *Attack) Flow(r Result) (f *model.Flow, complete bool) {
	a.mu.Lock()
	f = a.kept[r.Index]
	a.mu.Unlock()
	if f != nil {
		return f, true
	}
	e, err := a.cfg.Template.Render(r.Payload, a.cfg.Raw)
	if err != nil {
		return nil, false
	}
	return &model.Flow{Source: model.SourceFuzzer, Request: &model.Message{Method: e.Method, URL: e.URL, Headers: e.Headers, Body: e.Body}}, false
}
