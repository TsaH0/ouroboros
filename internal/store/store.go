package store

import (
	"context"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/query"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/scope"
)

// Store is the persistence abstraction for Ouroboros.
// Implementations: MemoryStore, SQLiteStore.
type Store interface {
	// --- Flows ---
	SaveFlow(ctx context.Context, f *model.Flow) error
	// GetFlow loads a flow with headers, bodies and raw wire bytes.
	GetFlow(ctx context.Context, id string) (*model.Flow, error)
	// ListFlows loads every flow with bodies, oldest first. It is meant for
	// exports; interactive views use ListRecentFlows or QueryFlows.
	ListFlows(ctx context.Context) ([]*model.Flow, error)
	// ListRecentFlows returns the newest limit flows, oldest first, as
	// metadata-only Partial flows (no headers or bodies).
	ListRecentFlows(ctx context.Context, limit int) ([]*model.Flow, error)
	// QueryFlows returns one keyset-paginated page of flow summaries.
	QueryFlows(ctx context.Context, q FlowQuery) (*FlowPage, error)
	DeleteFlow(ctx context.Context, id string) error
	// ClearFlows deletes every flow, its bodies, analyses and WebSocket
	// frames. Findings are kept: they are the engagement's issue list.
	ClearFlows(ctx context.Context) error

	// --- WebSockets ---
	SaveWSMessage(ctx context.Context, m *model.WSMessage) error
	// ListWSMessages returns frames oldest first; connID "" lists the newest
	// limit frames across all connections.
	ListWSMessages(ctx context.Context, connID string, limit int) ([]*model.WSMessage, error)

	// --- Findings ---
	// SaveFinding inserts f unless a finding with the same DedupKey exists,
	// in which case the new evidence flow is appended to it. It reports
	// whether a new finding was created.
	SaveFinding(ctx context.Context, f *model.Finding) (bool, error)
	ListFindings(ctx context.Context, filter FindingFilter) ([]*model.Finding, error)
	UpdateFinding(ctx context.Context, id string, status model.FindingStatus, notes string) error
	ClearFindings(ctx context.Context) error

	// --- Scope rules ---
	LoadScopeRules(ctx context.Context) ([]scope.Rule, error)
	SaveScopeRule(ctx context.Context, rule *scope.Rule) error
	DeleteScopeRule(ctx context.Context, id string) error

	// --- Scope presets (named Caido-style presets) ---
	ListScopePresets(ctx context.Context) ([]scope.Preset, error)
	SaveScopePreset(ctx context.Context, p *scope.Preset) error
	DeleteScopePreset(ctx context.Context, id string) error
	LoadScopeRulesForPreset(ctx context.Context, presetID string) ([]scope.Rule, error)

	// --- Recon ---
	SaveRecon(ctx context.Context, s *recon.ReconSummary) error
	ListRecon(ctx context.Context) ([]*recon.ReconSummary, error)
	GetRecon(ctx context.Context, target string) (*recon.ReconSummary, error)

	// --- Technologies ---
	SaveTechnology(ctx context.Context, runID string, t recon.Technology) error

	// --- Vulnerabilities ---
	SaveVulnerability(ctx context.Context, runID string, v recon.Vulnerability) error

	// --- Analyses ---
	SaveAnalysis(ctx context.Context, a *model.Analysis) error
	ListAnalyses(ctx context.Context, flowID string) ([]*model.Analysis, error)

	// --- Settings ---
	SaveSetting(ctx context.Context, key, value string) error
	GetSetting(ctx context.Context, key string) (string, error)

	Close() error
}

// FlowQuery selects one page of flow summaries. Pages are ordered by flow ID
// (ULIDs sort by creation time), newest first unless Ascending is set.
type FlowQuery struct {
	Filter    *query.Query
	Cursor    string // the Next of the previous page; "" for the first page
	Limit     int    // default 200, max 5000
	Ascending bool
}

// FlowPage is one page of results. Next is "" on the last page.
type FlowPage struct {
	Flows []model.FlowSummary
	Next  string
}

// FindingFilter narrows ListFindings.
type FindingFilter struct {
	MinSeverity model.Severity
	Status      model.FindingStatus // "" = any
	Host        string              // substring, "" = any
	Limit       int                 // default 500
}

func pageLimit(n int) int {
	switch {
	case n <= 0:
		return 200
	case n > 5000:
		return 5000
	}
	return n
}

// MatchesFinding reports whether f passes the filter.
func (ff FindingFilter) MatchesFinding(f *model.Finding) bool {
	if ff.MinSeverity != "" && f.Severity.Rank() < ff.MinSeverity.Rank() {
		return false
	}
	if ff.Status != "" && f.Status != ff.Status {
		return false
	}
	if ff.Host != "" && !containsFold(f.Host, ff.Host) {
		return false
	}
	return true
}
