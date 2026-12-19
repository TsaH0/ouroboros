// Package bus is the engine's in-process publish/subscribe event bus.
//
// Producers (the proxy, Repeater, Intruder, the audit engine) publish typed
// event values from internal/msg; consumers (the TUI bridge, the sitemap, the
// passive scanner, the logger, the headless runner) subscribe. Publish never
// blocks: each subscriber owns a bounded queue, and an event that does not fit
// is dropped for that subscriber and counted, so a slow consumer can never
// stall a proxied request.
package bus

import (
	"sync"
	"sync/atomic"
)

// DefaultBuffer is the queue length used when Subscribe is given buffer <= 0.
const DefaultBuffer = 1024

// Bus is a non-blocking broadcast bus. The zero value is not usable; call New.
type Bus struct {
	mu     sync.RWMutex
	subs   map[uint64]*Subscription
	nextID uint64
	closed bool
}

// Subscription is one consumer's queue. Read events from C until it is closed.
type Subscription struct {
	C <-chan any

	id      uint64
	ch      chan any
	filter  func(any) bool
	dropped atomic.Uint64
	bus     *Bus
	once    sync.Once
}

// New returns an empty bus.
func New() *Bus {
	return &Bus{subs: make(map[uint64]*Subscription)}
}

// Subscribe registers a consumer. filter, when non-nil, selects the events
// it receives. After Close, Subscribe returns an already-closed subscription.
func (b *Bus) Subscribe(buffer int, filter func(any) bool) *Subscription {
	if buffer <= 0 {
		buffer = DefaultBuffer
	}
	ch := make(chan any, buffer)
	s := &Subscription{C: ch, ch: ch, filter: filter, bus: b}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		close(ch)
		s.once.Do(func() {})
		return s
	}
	b.nextID++
	s.id = b.nextID
	b.subs[s.id] = s
	return s
}

// Publish delivers e to every matching subscriber without blocking.
func (b *Bus) Publish(e any) {
	if b == nil || e == nil {
		return
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return
	}
	for _, s := range b.subs {
		if s.filter != nil && !s.filter(e) {
			continue
		}
		select {
		case s.ch <- e:
		default:
			s.dropped.Add(1)
		}
	}
}

// Close closes every subscription. Later publishes are ignored.
func (b *Bus) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	for id, s := range b.subs {
		delete(b.subs, id)
		s.once.Do(func() { close(s.ch) })
	}
}

// Subscribers reports the number of live subscriptions.
func (b *Bus) Subscribers() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs)
}

// Dropped reports how many events this subscriber lost to a full queue.
func (s *Subscription) Dropped() uint64 { return s.dropped.Load() }

// Unsubscribe removes the subscription and closes C. It is idempotent.
func (s *Subscription) Unsubscribe() {
	b := s.bus
	b.mu.Lock()
	delete(b.subs, s.id)
	b.mu.Unlock()
	s.once.Do(func() { close(s.ch) })
}

// Types returns a filter accepting events whose dynamic type matches one of
// the samples, e.g. Types(msg.FlowCompleted{}, msg.WSFrame{}).
func Types(samples ...any) func(any) bool {
	return func(e any) bool {
		for _, s := range samples {
			if sameType(e, s) {
				return true
			}
		}
		return false
	}
}

// Handle runs fn for each event of type T on its own goroutine until the
// subscription closes. The returned function unsubscribes and waits for the
// goroutine to finish.
func Handle[T any](b *Bus, buffer int, fn func(T)) (stop func()) {
	sub := b.Subscribe(buffer, func(e any) bool { _, ok := e.(T); return ok })
	done := make(chan struct{})
	go func() {
		defer close(done)
		for e := range sub.C {
			fn(e.(T))
		}
	}()
	return func() {
		sub.Unsubscribe()
		<-done
	}
}
