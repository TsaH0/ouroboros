// Package audit is the passive scanner. It inspects completed flows —
// without sending any traffic — and raises Findings for issues visible in
// the exchange itself: missing security headers, weak cookies, permissive
// CORS, leaked secrets, verbose errors, reflected input and similar. Findings
// are deduplicated in the store and announced on the bus, so the TUI Issues
// workspace, the headless runner and the MCP server all see them.
package audit

import (
	"context"
	"crypto/rand"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/TsaH0/ouroboros/internal/bus"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/store"
)

// Check inspects one flow. It must not mutate the flow and must be safe for
// concurrent use.
type Check interface {
	ID() string
	Run(f *model.Flow) []model.Finding
}

// Engine runs passive checks asynchronously on a bounded queue.
type Engine struct {
	store store.Store
	bus   *bus.Bus
	logf  func(format string, args ...any)

	mu          sync.RWMutex
	checks      []Check
	inScopeOnly atomic.Bool
	enabled     atomic.Bool

	queue   chan *model.Flow
	dropped atomic.Uint64
	scanned atomic.Uint64
	wg      sync.WaitGroup
	stop    chan struct{}
	once    sync.Once
}

// QueueSize bounds flows waiting to be scanned; beyond it flows are skipped
// (counted in Dropped) rather than slowing the proxy.
const QueueSize = 4096

// New returns an engine with the built-in checks. Call Start to run it.
func New(st store.Store, b *bus.Bus) *Engine {
	e := &Engine{store: st, bus: b, logf: log.Printf, checks: BuiltinChecks(), queue: make(chan *model.Flow, QueueSize), stop: make(chan struct{})}
	e.enabled.Store(true)
	return e
}

// SetLogf sets where errors are reported (default log.Printf). Call it before
// Start.
func (e *Engine) SetLogf(logf func(format string, args ...any)) { e.logf = logf }

// AddCheck registers an extra check (e.g. from an extension).
func (e *Engine) AddCheck(c Check) {
	e.mu.Lock()
	e.checks = append(e.checks, c)
	e.mu.Unlock()
}

// SetEnabled pauses or resumes passive scanning.
func (e *Engine) SetEnabled(on bool) { e.enabled.Store(on) }

// Enabled reports whether passive scanning runs.
func (e *Engine) Enabled() bool { return e.enabled.Load() }

// SetInScopeOnly skips flows that are not in scope when on.
func (e *Engine) SetInScopeOnly(on bool) { e.inScopeOnly.Store(on) }

// InScopeOnly reports whether flows that are not in scope are skipped.
func (e *Engine) InScopeOnly() bool { return e.inScopeOnly.Load() }

// Stats returns flows scanned and flows skipped because the queue was full.
func (e *Engine) Stats() (scanned, dropped uint64) { return e.scanned.Load(), e.dropped.Load() }

// Start launches workers that scan queued flows.
func (e *Engine) Start(workers int) {
	if workers <= 0 {
		workers = 2
	}
	for i := 0; i < workers; i++ {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			for {
				select {
				case f := <-e.queue:
					e.Scan(context.Background(), f)
				case <-e.stop:
					e.drain()
					return
				}
			}
		}()
	}
}

// drain scans what is still queued.
func (e *Engine) drain() {
	for {
		select {
		case f := <-e.queue:
			e.Scan(context.Background(), f)
		default:
			return
		}
	}
}

// Close stops the workers once every queued flow is scanned. Submit must not
// be called after it.
func (e *Engine) Close() {
	e.once.Do(func() { close(e.stop) })
	e.wg.Wait()
}

// Submit queues a flow without blocking.
func (e *Engine) Submit(f *model.Flow) {
	if f == nil || !e.enabled.Load() || f.Request == nil || f.Response == nil {
		return
	}
	select {
	case e.queue <- f:
	default:
		e.dropped.Add(1)
	}
}

// Scan runs every check on f synchronously and records the findings. It
// returns the findings that were new.
func (e *Engine) Scan(ctx context.Context, f *model.Flow) []*model.Finding {
	if f == nil || f.Request == nil || f.Response == nil {
		return nil
	}
	if e.inScopeOnly.Load() && f.ScopeStatus != model.ScopeInScope {
		return nil
	}
	e.scanned.Add(1)
	f = f.Snapshot() // the checks see bodies decompressed
	f.Request, _ = f.Request.Decoded()
	f.Response, _ = f.Response.Decoded()
	e.mu.RLock()
	checks := append([]Check(nil), e.checks...)
	e.mu.RUnlock()
	var created []*model.Finding
	for _, c := range checks {
		for _, fd := range runSafe(c, f) {
			if fd.CheckID == "" {
				fd.CheckID = c.ID()
			}
			if fd.ID == "" {
				fd.ID = ulid.MustNew(ulid.Now(), rand.Reader).String()
			}
			if fd.Host == "" {
				fd.Host = f.Host
			}
			if fd.URL == "" {
				fd.URL = f.Request.URL
			}
			if len(fd.FlowIDs) == 0 {
				fd.FlowIDs = []string{f.ID}
			}
			if fd.Source == "" {
				fd.Source = "passive"
			}
			if fd.Confidence == "" {
				fd.Confidence = model.ConfidenceFirm
			}
			if fd.CreatedAt.IsZero() {
				fd.CreatedAt = time.Now()
			}
			isNew, err := e.store.SaveFinding(ctx, &fd)
			if err != nil {
				e.logf("audit: finding %q was not saved: %v", fd.Title, err)
				continue
			}
			if !isNew {
				continue
			}
			created = append(created, &fd)
			if e.bus != nil {
				e.bus.Publish(msg.FindingRaised{Finding: &fd})
			}
		}
	}
	return created
}

func runSafe(c Check, f *model.Flow) (out []model.Finding) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	return c.Run(f)
}
