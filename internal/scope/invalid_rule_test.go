package scope

import (
	"context"
	"testing"
)

// brokenStore returns rules that were written before patterns were validated.
type brokenStore struct{ rules []Rule }

func (s brokenStore) LoadScopeRules(context.Context) ([]Rule, error) { return s.rules, nil }
func (brokenStore) SaveScopeRule(context.Context, *Rule) error       { return nil }
func (brokenStore) DeleteScopeRule(context.Context, string) error    { return nil }

func hostRule(id, pattern string, mode MatchMode, action Action) Rule {
	return Rule{ID: id, Kind: RuleKindHost, Pattern: pattern, MatchMode: mode, Action: action, Enabled: true}
}

// An uncompilable regex used to be accepted, after which every later rule
// change was silently ignored because the matcher could not be rebuilt.
func TestInvalidRegexIsRejectedAndScopeKeepsWorking(t *testing.T) {
	m := NewManager(nil)
	bad := hostRule("", "([a-z", MatchModeRegex, ActionExclude)
	if _, err := m.AddRule(context.Background(), bad); err == nil {
		t.Fatal("AddRule accepted an invalid regex")
	}
	if _, err := m.AddRuleInMemory(bad); err == nil {
		t.Fatal("AddRuleInMemory accepted an invalid regex")
	}
	if err := m.ReplaceRules([]Rule{bad}); err == nil {
		t.Fatal("ReplaceRules accepted an invalid regex")
	}
	if n := len(m.Rules()); n != 0 {
		t.Fatalf("%d rules kept after rejected changes, want 0", n)
	}
	if _, err := m.AddRule(context.Background(), hostRule("", "ok.test", MatchModeLiteral, ActionInclude)); err != nil {
		t.Fatal(err)
	}
	if got := m.HostStatus("ok.test"); got != StatusInScope {
		t.Fatalf("status = %s, want in scope after a valid change", got)
	}
}

// A stored rule that cannot be compiled may be an exclusion, so the whole
// scope closes until it is removed instead of ignoring just that rule.
func TestStoredInvalidRuleFailsClosedUntilRemoved(t *testing.T) {
	m := NewManager(brokenStore{rules: []Rule{
		hostRule("good", "ok.test", MatchModeLiteral, ActionInclude),
		hostRule("bad", "([a-z", MatchModeRegex, ActionExclude),
	}})
	if err := m.Load(context.Background()); err == nil {
		t.Fatal("Load did not report the invalid rule")
	}
	if got := m.HostStatus("ok.test"); got != StatusUnknown {
		t.Fatalf("status = %s, want unknown while a rule is broken", got)
	}
	if err := m.DeleteRule(context.Background(), "bad"); err != nil {
		t.Fatal(err)
	}
	if got := m.HostStatus("ok.test"); got != StatusInScope {
		t.Fatalf("status = %s, want in scope once the broken rule is gone", got)
	}
}

// Wildcards after a leading "*." were taken literally, so an exclusion such as
// "*.corp.*" protected nothing.
func TestWildcardsAfterALeadingStarDot(t *testing.T) {
	for _, tc := range []struct {
		pattern, host string
		want          Status
	}{
		{"*.shop.*", "api.shop.com", StatusInScope},
		{"*.shop.*", "shop.com", StatusInScope},
		{"*.api-?.shop.com", "x.api-1.shop.com", StatusInScope},
		{"*.shop.com", "a.b.shop.com", StatusInScope},
		{"*.shop.com", "shop.com", StatusInScope},
		{"*.shop.com", "notshop.com", StatusUnknown},
		{"*.shop.com", "shopxcom", StatusUnknown},
	} {
		m, err := NewMatcher([]Rule{{ID: "1", Kind: RuleKindHost, Pattern: tc.pattern, MatchMode: MatchModeWildcard, Action: ActionInclude, Enabled: true}})
		if err != nil {
			t.Fatal(err)
		}
		if got := m.HostStatus(tc.host); got != tc.want {
			t.Errorf("%s on %s = %s, want %s", tc.pattern, tc.host, got, tc.want)
		}
	}
}
