package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/oklog/ulid/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/scope"
)

// SQLiteStore implements Store backed by a SQLite database with WAL mode.
type SQLiteStore struct {
	db *sql.DB
}

// FileURI returns the SQLite URI of a file. The characters that have a meaning
// in a URI are escaped, so any path names exactly that file.
func FileURI(path string) string {
	return "file:" + strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
}

// NewSQLiteStore opens or creates a SQLite database at path, runs migrations,
// and enables WAL mode.
func NewSQLiteStore(path string) (*SQLiteStore, error) {
	// Create the file first: SQLite would let other users read it, and it
	// holds captured credentials. The -wal and -shm files copy its mode.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	dsn := FileURI(path) + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	s := &SQLiteStore{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

// Close closes the database.
func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// --- Migrations ---

type migration struct {
	Version int
	Up      string
	// Go, when set, runs after Up inside the same transaction (data backfill).
	Go func(ctx context.Context, tx *sql.Tx) error
}

var migrations = []migration{
	{Version: 1, Up: schemaV1},
	{Version: 2, Up: schemaV2},
	{Version: 3, Up: schemaV3, Go: migrateV3Bodies},
}

const schemaV1 = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flows (
    id TEXT PRIMARY KEY,
    start_time TEXT NOT NULL,
    duration_ns INTEGER NOT NULL DEFAULT 0,
    client_addr TEXT NOT NULL DEFAULT '',
    server_addr TEXT NOT NULL DEFAULT '',
    scheme TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    scope_status TEXT NOT NULL DEFAULT 'unknown',
    tags TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    req_method TEXT,
    req_url TEXT,
    req_version TEXT,
    req_headers TEXT,
    req_body BLOB,
    resp_status INTEGER,
    resp_version TEXT,
    resp_headers TEXT,
    resp_body BLOB
);
CREATE INDEX IF NOT EXISTS idx_flows_start ON flows(start_time);
CREATE INDEX IF NOT EXISTS idx_flows_host ON flows(host);

CREATE TABLE IF NOT EXISTS analyses (
    id TEXT PRIMARY KEY,
    flow_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analyses_flow ON analyses(flow_id);

CREATE TABLE IF NOT EXISTS recon_runs (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    created_at TEXT NOT NULL,
    summary_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_recon_target ON recon_runs(target);

CREATE TABLE IF NOT EXISTS technologies (
    run_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    run_id TEXT NOT NULL,
    cve TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    exploit_ref TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_rules (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    pattern TEXT NOT NULL,
    match_mode TEXT NOT NULL,
    action TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
`

const schemaV2 = `
ALTER TABLE scope_rules ADD COLUMN preset_id TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS scope_presets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scope_presets_name ON scope_presets(name);
CREATE INDEX IF NOT EXISTS idx_scope_rules_preset ON scope_rules(preset_id);
`

func (s *SQLiteStore) migrate() error {
	// Create schema_migrations if it doesn't exist.
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`)
	if err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	// Get current version.
	var current int
	err = s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current)
	if err != nil {
		return fmt.Errorf("read current version: %w", err)
	}

	for _, m := range migrations {
		if m.Version <= current {
			continue
		}
		tx, err := s.db.Begin()
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", m.Version, err)
		}
		if _, err := tx.Exec(m.Up); err != nil {
			tx.Rollback()
			return fmt.Errorf("apply migration %d: %w", m.Version, err)
		}
		if m.Go != nil {
			if err := m.Go(context.Background(), tx); err != nil {
				tx.Rollback()
				return fmt.Errorf("backfill migration %d: %w", m.Version, err)
			}
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, m.Version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.Version, err)
		}
	}
	return nil
}

// --- Scope rules ---

func (s *SQLiteStore) LoadScopeRules(ctx context.Context) ([]scope.Rule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, preset_id, kind, pattern, match_mode, action, enabled, priority, note, created_at, updated_at FROM scope_rules ORDER BY priority DESC, created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rules []scope.Rule
	for rows.Next() {
		var r scope.Rule
		var enabled int
		var createdStr, updatedStr string
		if err := rows.Scan(&r.ID, &r.PresetID, &r.Kind, &r.Pattern, &r.MatchMode, &r.Action, &enabled, &r.Priority, &r.Note, &createdStr, &updatedStr); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		r.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func (s *SQLiteStore) SaveScopeRule(ctx context.Context, rule *scope.Rule) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO scope_rules (id, preset_id, kind, pattern, match_mode, action, enabled, priority, note, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		rule.ID, rule.PresetID, rule.Kind, rule.Pattern, rule.MatchMode, rule.Action, boolToInt(rule.Enabled), rule.Priority, rule.Note,
		rule.CreatedAt.UTC().Format(time.RFC3339Nano),
		rule.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *SQLiteStore) DeleteScopeRule(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scope_rules WHERE id = ?`, id)
	return err
}

// --- Scope presets ---

func (s *SQLiteStore) ListScopePresets(ctx context.Context) ([]scope.Preset, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, created_at, updated_at FROM scope_presets ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var presets []scope.Preset
	for rows.Next() {
		var p scope.Preset
		var createdStr, updatedStr string
		if err := rows.Scan(&p.ID, &p.Name, &createdStr, &updatedStr); err != nil {
			return nil, err
		}
		p.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
		presets = append(presets, p)
	}
	return presets, rows.Err()
}

func (s *SQLiteStore) SaveScopePreset(ctx context.Context, p *scope.Preset) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO scope_presets (id, name, created_at, updated_at) VALUES (?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, updated_at=excluded.updated_at`,
		p.ID, p.Name,
		p.CreatedAt.UTC().Format(time.RFC3339Nano),
		p.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (s *SQLiteStore) DeleteScopePreset(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scope_presets WHERE id = ?`, id)
	return err
}

func (s *SQLiteStore) LoadScopeRulesForPreset(ctx context.Context, presetID string) ([]scope.Rule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, preset_id, kind, pattern, match_mode, action, enabled, priority, note, created_at, updated_at
		 FROM scope_rules WHERE preset_id = ? ORDER BY priority DESC, created_at`,
		presetID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []scope.Rule
	for rows.Next() {
		var r scope.Rule
		var enabled int
		var createdStr, updatedStr string
		if err := rows.Scan(&r.ID, &r.PresetID, &r.Kind, &r.Pattern, &r.MatchMode, &r.Action, &enabled, &r.Priority, &r.Note, &createdStr, &updatedStr); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		r.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

// --- Recon ---

func (s *SQLiteStore) SaveRecon(ctx context.Context, summary *recon.ReconSummary) error {
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return fmt.Errorf("marshal recon summary: %w", err)
	}
	id := ulid.MustNewDefault(time.Now()).String()
	_, err = s.db.ExecContext(ctx, `INSERT INTO recon_runs (id, target, created_at, summary_json) VALUES (?,?,?,?)`,
		id, summary.Target, summary.CreatedAt.UTC().Format(time.RFC3339Nano), string(summaryJSON))
	return err
}

func (s *SQLiteStore) ListRecon(ctx context.Context) ([]*recon.ReconSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT summary_json FROM recon_runs ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*recon.ReconSummary
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var summary recon.ReconSummary
		if err := json.Unmarshal([]byte(raw), &summary); err != nil {
			return nil, err
		}
		results = append(results, &summary)
	}
	return results, rows.Err()
}

func (s *SQLiteStore) GetRecon(ctx context.Context, target string) (*recon.ReconSummary, error) {
	row := s.db.QueryRowContext(ctx, `SELECT summary_json FROM recon_runs WHERE target = ? ORDER BY created_at DESC LIMIT 1`, target)
	var raw string
	if err := row.Scan(&raw); err == sql.ErrNoRows {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var summary recon.ReconSummary
	if err := json.Unmarshal([]byte(raw), &summary); err != nil {
		return nil, err
	}
	return &summary, nil
}

// --- Technologies ---

func (s *SQLiteStore) SaveTechnology(ctx context.Context, runID string, t recon.Technology) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO technologies (run_id, name, version, confidence, host, source) VALUES (?,?,?,?,?,?)`,
		runID, t.Name, t.Version, t.Confidence, t.Host, t.Source)
	return err
}

// --- Vulnerabilities ---

func (s *SQLiteStore) SaveVulnerability(ctx context.Context, runID string, v recon.Vulnerability) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO vulnerabilities (run_id, cve, title, severity, exploit_ref, source) VALUES (?,?,?,?,?,?)`,
		runID, v.CVE, v.Title, v.Severity, v.ExploitRef, v.Source)
	return err
}

// --- Analyses ---

func (s *SQLiteStore) SaveAnalysis(ctx context.Context, a *model.Analysis) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO analyses (id, flow_id, kind, provider, model, summary, raw_json, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		a.ID, a.FlowID, a.Kind, a.Provider, a.Model, a.Summary, a.RawJSON, a.CreatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *SQLiteStore) ListAnalyses(ctx context.Context, flowID string) ([]*model.Analysis, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, flow_id, kind, provider, model, summary, raw_json, created_at FROM analyses WHERE flow_id = ? ORDER BY created_at`, flowID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*model.Analysis
	for rows.Next() {
		var a model.Analysis
		var createdStr string
		if err := rows.Scan(&a.ID, &a.FlowID, &a.Kind, &a.Provider, &a.Model, &a.Summary, &a.RawJSON, &createdStr); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		results = append(results, &a)
	}
	return results, rows.Err()
}

// --- Settings ---

func (s *SQLiteStore) SaveSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)`, key, value)
	return err
}

func (s *SQLiteStore) GetSetting(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return value, err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
