package scope

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/TsaH0/ouroboros/internal/model"
)

// Manager is a thread-safe scope rule manager backed by a RuleStore.
// It maintains a compiled Matcher that is atomically swapped on every mutation.
// It also manages named Presets: a set of named rule collections.
// Exactly one preset is "active" at a time; its rules drive the Matcher.
type Manager struct {
	mu             sync.Mutex
	store          RuleStore
	presetStore    PresetStore
	rules          []Rule   // rules for the active preset (or global if none)
	activePresetID string   // empty = global / no preset selected
	presets        []Preset // cached list of all presets
	matcher        atomic.Pointer[Matcher]
}

// NewManager creates a Manager and loads rules from the store.
// If the store also implements PresetStore, preset management is enabled.
func NewManager(store RuleStore) *Manager {
	m := &Manager{store: store}
	if ps, ok := store.(PresetStore); ok {
		m.presetStore = ps
	}
	m.matcher.Store(&Matcher{})
	return m
}

// Load reloads rules (and presets) from the store and rebuilds the matcher.
func (m *Manager) Load(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	// Load presets first.
	if m.presetStore != nil {
		presets, err := m.presetStore.ListScopePresets(ctx)
		if err != nil {
			return fmt.Errorf("load scope presets: %w", err)
		}
		m.mu.Lock()
		m.presets = presets
		m.mu.Unlock()
	}
	return m.loadRules(ctx, m.ActivePresetID())
}

// loadRules makes the stored rules of a preset ("" = all rules) the active
// ones and rebuilds the matcher.
func (m *Manager) loadRules(ctx context.Context, presetID string) error {
	if m.store == nil || (presetID != "" && m.presetStore == nil) {
		return nil
	}
	var rules []Rule
	var err error
	if presetID == "" {
		rules, err = m.store.LoadScopeRules(ctx)
	} else {
		rules, err = m.presetStore.LoadScopeRulesForPreset(ctx, presetID)
	}
	if err != nil {
		return fmt.Errorf("load scope rules: %w", err)
	}
	m.mu.Lock()
	m.activePresetID = presetID
	m.rules = rules
	m.mu.Unlock()
	return m.rebuild()
}

// Rules returns a copy of the currently active rules.
func (m *Manager) Rules() []Rule {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := make([]Rule, len(m.rules))
	copy(r, m.rules)
	return r
}

// --- Preset management ---

// ListPresets returns all known presets (cached).
func (m *Manager) ListPresets() []Preset {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := make([]Preset, len(m.presets))
	copy(p, m.presets)
	return p
}

// ActivePresetID returns the active preset's ID (empty = global mode).
func (m *Manager) ActivePresetID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activePresetID
}

// ActivePresetName returns the active preset name, or "Global" if none.
func (m *Manager) ActivePresetName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activePresetID == "" {
		return "Global"
	}
	for _, p := range m.presets {
		if p.ID == m.activePresetID {
			return p.Name
		}
	}
	return "Unknown"
}

// CreatePreset creates and persists a new named scope preset.
func (m *Manager) CreatePreset(ctx context.Context, name string) (Preset, error) {
	if name == "" {
		return Preset{}, fmt.Errorf("preset name is required")
	}
	if strings.EqualFold(name, "Global") {
		return Preset{}, fmt.Errorf("%q is the name of the scope without a preset", name)
	}
	for _, p := range m.ListPresets() {
		if strings.EqualFold(p.Name, name) {
			return Preset{}, fmt.Errorf("a preset named %q already exists", p.Name)
		}
	}
	now := time.Now()
	p := Preset{
		ID:        ulid.MustNewDefault(now).String(),
		Name:      name,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if m.presetStore != nil {
		if err := m.presetStore.SaveScopePreset(ctx, &p); err != nil {
			return p, fmt.Errorf("save preset: %w", err)
		}
	}
	m.mu.Lock()
	m.presets = append(m.presets, p)
	m.mu.Unlock()
	return p, nil
}

// DeletePreset removes a preset and all its rules, switches to global if it was active.
func (m *Manager) DeletePreset(ctx context.Context, id string) error {
	if m.presetStore != nil {
		// Rules left behind would silently count in the global scope.
		rules, err := m.presetStore.LoadScopeRulesForPreset(ctx, id)
		if err != nil {
			return fmt.Errorf("load the preset's rules: %w", err)
		}
		for _, r := range rules {
			if err := m.store.DeleteScopeRule(ctx, r.ID); err != nil {
				return fmt.Errorf("delete the preset's rules: %w", err)
			}
		}
		if err := m.presetStore.DeleteScopePreset(ctx, id); err != nil {
			return fmt.Errorf("delete preset: %w", err)
		}
	}
	m.mu.Lock()
	filtered := make([]Preset, 0, len(m.presets))
	for _, p := range m.presets {
		if p.ID != id {
			filtered = append(filtered, p)
		}
	}
	m.presets = filtered
	wasActive := m.activePresetID == id
	if wasActive {
		m.activePresetID = ""
	}
	m.rules = slices.DeleteFunc(m.rules, func(r Rule) bool { return r.PresetID == id })
	m.mu.Unlock()
	if wasActive {
		return m.loadRules(ctx, "")
	}
	return m.rebuild()
}

// ActivatePreset switches the active preset: from now on only its rules decide
// what is in scope. Stored flows keep the scope status they were recorded with.
// Pass an empty id to return to global (all-rules) mode.
func (m *Manager) ActivatePreset(ctx context.Context, id string) error {
	return m.loadRules(ctx, id)
}

// AddRule adds a rule to the currently active preset, persists it, and rebuilds.
func (m *Manager) AddRule(ctx context.Context, r Rule) (Rule, error) {
	if err := validateRule(r); err != nil {
		return r, err
	}
	now := time.Now()
	r.ID = ulid.MustNewDefault(now).String()
	r.CreatedAt = now
	r.UpdatedAt = now
	m.mu.Lock()
	r.PresetID = m.activePresetID
	m.mu.Unlock()

	if m.store != nil {
		if err := m.store.SaveScopeRule(ctx, &r); err != nil {
			return r, fmt.Errorf("save rule: %w", err)
		}
	}

	m.mu.Lock()
	m.rules = append(m.rules, r)
	m.mu.Unlock()
	return r, m.rebuild()
}

// AddRuleInMemory adds a rule without persisting to the store.
// Used for session-only scope toggles (s key, i key) so the
// next session starts clean.
func (m *Manager) AddRuleInMemory(r Rule) (Rule, error) {
	if err := validateRule(r); err != nil {
		return r, err
	}
	now := time.Now()
	r.ID = ulid.MustNewDefault(now).String()
	r.CreatedAt = now
	r.UpdatedAt = now

	m.mu.Lock()
	r.PresetID = m.activePresetID
	m.rules = append(m.rules, r)
	m.mu.Unlock()
	return r, m.rebuild()
}

// DeleteRule removes a rule by ID, persists the deletion, and rebuilds.
func (m *Manager) DeleteRule(ctx context.Context, id string) error {
	if m.store != nil {
		if err := m.store.DeleteScopeRule(ctx, id); err != nil {
			return fmt.Errorf("delete rule: %w", err)
		}
	}

	m.mu.Lock()
	filtered := make([]Rule, 0, len(m.rules))
	for _, r := range m.rules {
		if r.ID != id {
			filtered = append(filtered, r)
		}
	}
	m.rules = filtered
	m.mu.Unlock()
	return m.rebuild()
}

// SetEnabled toggles a rule's enabled state, persists, and rebuilds. A rule
// whose pattern is invalid cannot be enabled.
func (m *Manager) SetEnabled(ctx context.Context, id string, enabled bool) error {
	rules := m.Rules()
	i := slices.IndexFunc(rules, func(r Rule) bool { return r.ID == id })
	if i < 0 {
		return fmt.Errorf("rule %s not found", id)
	}
	if enabled {
		if err := validateRule(rules[i]); err != nil {
			return err
		}
	}
	rules[i].Enabled = enabled
	rules[i].UpdatedAt = time.Now()

	if m.store != nil {
		if err := m.store.SaveScopeRule(ctx, &rules[i]); err != nil {
			return fmt.Errorf("save rule: %w", err)
		}
	}

	m.mu.Lock()
	m.rules = rules
	m.mu.Unlock()
	return m.rebuild()
}

// ReplaceRules replaces all scope rules in-memory (no store I/O).
// Used by project load to swap the active ruleset. If any rule is invalid
// nothing changes.
func (m *Manager) ReplaceRules(rules []Rule) error {
	for _, r := range rules {
		if err := validateRule(r); err != nil {
			return fmt.Errorf("rule %q: %w", r.Pattern, err)
		}
	}
	m.mu.Lock()
	m.rules = slices.Clone(rules)
	m.mu.Unlock()
	return m.rebuild()
}

// RemoveHostRulesInMemory removes literal host rules without persisting the
// deletion and returns how many were removed. Used for session-only scope
// toggles.
func (m *Manager) RemoveHostRulesInMemory(host string) (int, error) {
	m.mu.Lock()
	before := len(m.rules)
	m.rules = slices.DeleteFunc(slices.Clone(m.rules), func(r Rule) bool {
		return r.Kind == RuleKindHost && r.MatchMode == MatchModeLiteral && r.Pattern == host
	})
	removed := before - len(m.rules)
	m.mu.Unlock()
	if removed == 0 {
		return 0, nil
	}
	return removed, m.rebuild()
}

// Evaluate returns true if the URL is explicitly in scope.
func (m *Manager) Evaluate(u *url.URL) bool {
	matcher := m.matcher.Load()
	if matcher == nil {
		return false
	}
	return matcher.Evaluate(u)
}

// Status returns the tri-state scope status for a URL.
func (m *Manager) Status(u *url.URL) model.ScopeStatus {
	matcher := m.matcher.Load()
	if matcher == nil {
		return StatusUnknown
	}
	return matcher.Status(u)
}

// NamesHost reports whether u is in scope because of a rule written for its
// host. Rules that would include unrelated hosts as well, such as "*" or
// "*.com", do not count. Tools that send many requests ask for this instead of
// Status, so that the default scope of every host never authorises them.
func (m *Manager) NamesHost(u *url.URL) bool {
	matcher := m.matcher.Load()
	return matcher != nil && matcher.NamesHost(u)
}

// HostStatus returns the scope status for a bare hostname.
func (m *Manager) HostStatus(host string) model.ScopeStatus {
	if strings.Contains(host, ":") && net.ParseIP(host) != nil {
		host = "[" + host + "]" // IPv6 addresses are bracketed in URLs
	}
	u := &url.URL{Scheme: "https", Host: host, Path: "/"}
	return m.Status(u)
}

// rebuild atomically replaces the compiled matcher. Mutations validate rules
// first, so a failure means the store holds a broken rule. It might be an
// exclusion, so scope fails closed: nothing is in scope until it is fixed.
func (m *Manager) rebuild() error {
	matcher, err := NewMatcher(m.Rules())
	if err != nil {
		m.matcher.Store(&Matcher{})
		return fmt.Errorf("nothing is in scope until this rule is removed or disabled: %w", err)
	}
	m.matcher.Store(matcher)
	return nil
}

// validateRule checks that a rule has valid fields and a pattern that compiles.
func validateRule(r Rule) error {
	if r.Pattern == "" {
		return fmt.Errorf("pattern is required")
	}
	switch r.Kind {
	case RuleKindHost, RuleKindPath, RuleKindURL:
	default:
		return fmt.Errorf("invalid rule kind: %s", r.Kind)
	}
	switch r.MatchMode {
	case MatchModeLiteral, MatchModeWildcard, MatchModeRegex:
	default:
		return fmt.Errorf("invalid match mode: %s", r.MatchMode)
	}
	switch r.Action {
	case ActionInclude, ActionExclude:
	default:
		return fmt.Errorf("invalid action: %s", r.Action)
	}
	_, err := compilePattern(r.Kind, r.Pattern, r.MatchMode)
	return err
}
