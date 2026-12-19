package store

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/TsaH0/ouroboros/internal/model"
)

// memoryExtras holds the WebSocket and finding state added with schema v3,
// under its own lock.
type memoryExtras struct {
	mu       sync.RWMutex
	ws       []*model.WSMessage
	findings []*model.Finding
	byKey    map[string]*model.Finding
}

const maxMemoryWS = 20000

func (s *MemoryStore) ext() *memoryExtras {
	e := &s.extra
	e.mu.Lock()
	if e.byKey == nil {
		e.byKey = make(map[string]*model.Finding)
	}
	e.mu.Unlock()
	return e
}

func (s *MemoryStore) ListRecentFlows(_ context.Context, limit int) ([]*model.Flow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 5000
	}
	start := max(0, len(s.flows)-limit)
	out := make([]*model.Flow, 0, len(s.flows)-start)
	for _, f := range s.flows[start:] {
		sum := model.Summarize(f)
		p := partialFromSummary(sum)
		out = append(out, p)
	}
	return out, nil
}

func (s *MemoryStore) QueryFlows(_ context.Context, q FlowQuery) (*FlowPage, error) {
	if _, _, err := q.Filter.SQL(); err != nil {
		// Reject the same malformed queries SQLite would.
		return nil, err
	}
	s.mu.RLock()
	sorted := append([]*model.Flow(nil), s.flows...)
	s.mu.RUnlock()
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	if !q.Ascending {
		for i, j := 0, len(sorted)-1; i < j; i, j = i+1, j-1 {
			sorted[i], sorted[j] = sorted[j], sorted[i]
		}
	}
	limit := pageLimit(q.Limit)
	page := &FlowPage{}
	for _, f := range sorted {
		if q.Cursor != "" {
			if q.Ascending && f.ID <= q.Cursor || !q.Ascending && f.ID >= q.Cursor {
				continue
			}
		}
		if !q.Filter.Match(f) {
			continue
		}
		if len(page.Flows) == limit {
			page.Next = page.Flows[limit-1].ID
			break
		}
		page.Flows = append(page.Flows, model.Summarize(f))
	}
	return page, nil
}

func (s *MemoryStore) SaveWSMessage(_ context.Context, m *model.WSMessage) error {
	e := s.ext()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ws = append(e.ws, m)
	if len(e.ws) > maxMemoryWS {
		e.ws = append([]*model.WSMessage(nil), e.ws[len(e.ws)-maxMemoryWS:]...)
	}
	return nil
}

func (s *MemoryStore) ListWSMessages(_ context.Context, connID string, limit int) ([]*model.WSMessage, error) {
	e := s.ext()
	e.mu.RLock()
	defer e.mu.RUnlock()
	limit = pageLimit(limit)
	var out []*model.WSMessage
	for i := len(e.ws) - 1; i >= 0 && len(out) < limit; i-- {
		if connID == "" || e.ws[i].ConnID == connID {
			out = append(out, e.ws[i])
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (s *MemoryStore) SaveFinding(_ context.Context, f *model.Finding) (bool, error) {
	e := s.ext()
	e.mu.Lock()
	defer e.mu.Unlock()
	if f.Status == "" {
		f.Status = model.FindingOpen
	}
	if old, ok := e.byKey[f.DedupKey()]; ok {
		old.FlowIDs = mergeIDs(old.FlowIDs, f.FlowIDs, maxEvidenceFlows)
		f.ID = old.ID
		return false, nil
	}
	cp := *f
	cp.FlowIDs = append([]string(nil), f.FlowIDs...)
	e.findings = append(e.findings, &cp)
	e.byKey[f.DedupKey()] = &cp
	return true, nil
}

func (s *MemoryStore) ListFindings(_ context.Context, ff FindingFilter) ([]*model.Finding, error) {
	e := s.ext()
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []*model.Finding
	for _, f := range e.findings {
		if ff.MatchesFinding(f) {
			cp := *f
			out = append(out, &cp)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := out[i].Severity.Rank(), out[j].Severity.Rank(); a != b {
			return a > b
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	limit := ff.Limit
	if limit <= 0 {
		limit = 500
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *MemoryStore) UpdateFinding(_ context.Context, id string, status model.FindingStatus, notes string) error {
	e := s.ext()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, f := range e.findings {
		if f.ID == id {
			f.Status = status
			f.Notes = notes
			return nil
		}
	}
	return fmt.Errorf("finding %s not found", id)
}

func (s *MemoryStore) ClearFindings(_ context.Context) error {
	e := s.ext()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.findings = nil
	e.byKey = make(map[string]*model.Finding)
	return nil
}

// Compile-time interface checks.
var (
	_ Store = (*MemoryStore)(nil)
	_ Store = (*SQLiteStore)(nil)
)
