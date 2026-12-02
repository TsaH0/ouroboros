package store

import (
	"context"
	"sync"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
)

func TestMemoryStore_SaveAndGet(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()

	f := &model.Flow{ID: "test-1", Host: "example.com"}
	if err := s.SaveFlow(ctx, f); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}

	got, err := s.GetFlow(ctx, "test-1")
	if err != nil {
		t.Fatalf("GetFlow: %v", err)
	}
	if got == nil {
		t.Fatal("GetFlow returned nil")
	}
	if got.Host != "example.com" {
		t.Fatalf("expected host example.com, got %s", got.Host)
	}
}

func TestMemoryStore_GetMissing(t *testing.T) {
	s := NewMemoryStore()
	got, err := s.GetFlow(context.Background(), "nonexistent")
	if err != nil {
		t.Fatalf("GetFlow: %v", err)
	}
	if got != nil {
		t.Fatal("expected nil for missing flow")
	}
}

func TestMemoryStore_List(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		f := &model.Flow{ID: string(rune('A' + i))}
		if err := s.SaveFlow(ctx, f); err != nil {
			t.Fatalf("SaveFlow: %v", err)
		}
	}

	flows, err := s.ListFlows(ctx)
	if err != nil {
		t.Fatalf("ListFlows: %v", err)
	}
	if len(flows) != 5 {
		t.Fatalf("expected 5 flows, got %d", len(flows))
	}
}

func TestMemoryStore_ConcurrentSafety(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			f := &model.Flow{ID: string(rune(n))}
			_ = s.SaveFlow(ctx, f)
		}(i)
	}
	wg.Wait()

	flows, err := s.ListFlows(ctx)
	if err != nil {
		t.Fatalf("ListFlows: %v", err)
	}
	if len(flows) != 100 {
		t.Fatalf("expected 100 flows, got %d", len(flows))
	}
}

// A flow is saved more than once (intercepted, then final); like SQLite's
// upsert, the memory store must keep one entry holding the latest state.
func TestMemoryStore_SaveFlowTwiceReplaces(t *testing.T) {
	s := NewMemoryStore()
	ctx := context.Background()

	if err := s.SaveFlow(ctx, &model.Flow{ID: "a", State: model.FlowIntercepted}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFlow(ctx, &model.Flow{ID: "b", State: model.FlowCompleted}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFlow(ctx, &model.Flow{ID: "a", State: model.FlowCompleted}); err != nil {
		t.Fatal(err)
	}

	flows, _ := s.ListFlows(ctx)
	if len(flows) != 2 {
		t.Fatalf("ListFlows returned %d flows, want 2", len(flows))
	}
	if flows[0].ID != "a" || flows[1].ID != "b" {
		t.Fatalf("order = [%s %s], want insertion order [a b]", flows[0].ID, flows[1].ID)
	}
	if flows[0].State != model.FlowCompleted {
		t.Fatalf("flow a state = %s, want the latest save (completed)", flows[0].State)
	}
	got, _ := s.GetFlow(ctx, "a")
	if got.State != model.FlowCompleted {
		t.Fatalf("GetFlow a state = %s, want completed", got.State)
	}
}
