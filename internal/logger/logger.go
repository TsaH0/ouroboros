// Package logger keeps a bounded, real-time log of every HTTP exchange made
// by any tool (proxy, Repeater, scanner, extensions, recon) — not just
// browser traffic — for the Logger workspace.
package logger

import (
	"sync"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/query"
)

// DefaultCapacity is the number of entries kept.
const DefaultCapacity = 10000

// Log is a fixed-size ring buffer of flow summaries. Safe for concurrent use.
type Log struct {
	mu    sync.RWMutex
	buf   []model.FlowSummary
	next  int
	full  bool
	total uint64
	gen   uint64
}

func New(capacity int) *Log {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Log{buf: make([]model.FlowSummary, capacity)}
}

// Add appends a completed flow's summary, evicting the oldest when full.
func (l *Log) Add(f *model.Flow) {
	if f == nil {
		return
	}
	s := model.Summarize(f)
	l.mu.Lock()
	l.buf[l.next] = s
	l.next = (l.next + 1) % len(l.buf)
	if l.next == 0 {
		l.full = true
	}
	l.total++
	l.gen++
	l.mu.Unlock()
}

// Generation changes whenever the log does.
func (l *Log) Generation() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.gen
}

// Total is the number of entries added since the log was last cleared.
func (l *Log) Total() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.total
}

// Len is the number of entries currently held.
func (l *Log) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.full {
		return len(l.buf)
	}
	return l.next
}

// Entries returns held entries oldest first, filtered by q's metadata terms
// (full-text terms need bodies, which the log does not keep, and are
// ignored).
func (l *Log) Entries(q *query.Query) []model.FlowSummary {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var out []model.FlowSummary
	emit := func(s model.FlowSummary) {
		if q.MatchSummary(&s) {
			out = append(out, s)
		}
	}
	if l.full {
		for _, s := range l.buf[l.next:] {
			emit(s)
		}
	}
	for _, s := range l.buf[:l.next] {
		emit(s)
	}
	return out
}

// Clear drops every entry.
func (l *Log) Clear() {
	l.mu.Lock()
	for i := range l.buf {
		l.buf[i] = model.FlowSummary{}
	}
	l.next, l.full, l.total = 0, false, 0
	l.gen++
	l.mu.Unlock()
}
