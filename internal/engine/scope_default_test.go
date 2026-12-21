package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

type unreadableScopeStore struct{ *store.MemoryStore }

func (unreadableScopeStore) LoadScopeRules(context.Context) ([]scope.Rule, error) {
	return nil, errors.New("disk I/O error")
}

// A failed load looks like "no rules yet". Adding the default allow-all rule
// then would widen the user's scope to every host.
func TestUnreadableScopeDoesNotBecomeAllowAll(t *testing.T) {
	e, err := New(context.Background(), unreadableScopeStore{store.NewMemoryStore()}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if rules := e.Scope.Rules(); len(rules) != 0 {
		t.Fatalf("rules = %+v, want none", rules)
	}
}

func TestFirstRunGetsTheDefaultScope(t *testing.T) {
	e, err := New(context.Background(), store.NewMemoryStore(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if rules := e.Scope.Rules(); len(rules) != 1 || rules[0].Pattern != "*" {
		t.Fatalf("rules = %+v, want the default wildcard", rules)
	}
}
