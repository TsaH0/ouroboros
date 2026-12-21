package mcpserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	_ "modernc.org/sqlite"

	"github.com/TsaH0/ouroboros/internal/store"
)

// Bounds applied to every tool so a single call cannot flood the model's
// context window or pin the database.
const (
	defaultLimit     = 50
	maxLimit         = 500
	defaultBodyBytes = 16 * 1024
	maxBodyBytes     = 1024 * 1024
	// scanCap bounds rows examined by tools that post-process in Go
	// (parameter extraction, triage classification).
	scanCap = 5000
)

// ErrNotFound is returned when a flow ID or prefix matches nothing.
var ErrNotFound = errors.New("not found")

// DB is a lazily opened, query-only handle on the Ouroboros SQLite database.
//
// It is opened lazily so the MCP server can start before Ouroboros has ever
// run (MCP clients usually spawn servers at session start); tools report a
// clear error until the database exists.
type DB struct {
	path string

	mu sync.Mutex
	db *sql.DB
}

// NewDB returns a handle for the database at path. No I/O happens until the
// first query.
func NewDB(path string) *DB {
	return &DB{path: path}
}

// Path returns the configured database path.
func (d *DB) Path() string { return d.path }

// Close releases the underlying connection pool, if open.
func (d *DB) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.db == nil {
		return nil
	}
	err := d.db.Close()
	d.db = nil
	return err
}

func (d *DB) conn() (*sql.DB, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.db != nil {
		return d.db, nil
	}
	// Opening read-write would silently create an empty database; check first.
	if _, err := os.Stat(d.path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("ouroboros database not found at %s: run ouroboros to capture traffic first, or pass --db", d.path)
		}
		return nil, fmt.Errorf("stat database: %w", err)
	}
	// query_only rejects every write at the SQL layer. We deliberately do not
	// use mode=ro: a read-only connection cannot create the WAL shared-memory
	// file, which breaks reads while the proxy holds the database open.
	dsn := store.FileURI(d.path) + "?_pragma=query_only(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(4)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	// Bodies moved to flow_bodies in schema v3; an older database must be
	// migrated by the read-write app first (this handle is query-only).
	var version int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&version); err != nil {
		db.Close()
		return nil, fmt.Errorf("read schema version: %w", err)
	}
	if version < minSchemaVersion {
		db.Close()
		return nil, fmt.Errorf("database schema is v%d but this server needs v%d: start ouroboros once to migrate it", version, minSchemaVersion)
	}
	d.db = db
	return db, nil
}

// minSchemaVersion is the first schema with flow_bodies, flows_fts and findings.
const minSchemaVersion = 3

// resolveFlowID maps an exact flow ID or a unique ID prefix to a full ID.
func (d *DB) resolveFlowID(ctx context.Context, idOrPrefix string) (string, error) {
	idOrPrefix = strings.TrimSpace(idOrPrefix)
	if idOrPrefix == "" {
		return "", errors.New("flow id is required")
	}
	db, err := d.conn()
	if err != nil {
		return "", err
	}
	var id string
	err = db.QueryRowContext(ctx, `SELECT id FROM flows WHERE id = ?`, idOrPrefix).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT id FROM flows WHERE id LIKE ? ESCAPE '\' ORDER BY start_time DESC LIMIT 6`,
		likePrefix(idOrPrefix))
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var matches []string
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return "", err
		}
		matches = append(matches, m)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("flow %q: %w", idOrPrefix, ErrNotFound)
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("flow prefix %q is ambiguous (matches %s, ...): use more characters", idOrPrefix, strings.Join(matches[:min(3, len(matches))], ", "))
	}
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// likeContains builds a LIKE pattern matching s as a literal substring. Use
// with ESCAPE '\'.
func likeContains(s string) string { return "%" + likeEscaper.Replace(s) + "%" }

// likePrefix builds a LIKE pattern matching s as a literal prefix.
func likePrefix(s string) string { return likeEscaper.Replace(s) + "%" }

func clampLimit(n int) int {
	switch {
	case n <= 0:
		return defaultLimit
	case n > maxLimit:
		return maxLimit
	default:
		return n
	}
}

func clampBodyBytes(n int) int {
	switch {
	case n <= 0:
		return defaultBodyBytes
	case n > maxBodyBytes:
		return maxBodyBytes
	default:
		return n
	}
}

// where accumulates SQL predicates with their bound arguments. Every value
// from a tool call goes through args — never into the SQL text.
type where struct {
	clauses []string
	args    []any
}

func (w *where) add(clause string, args ...any) {
	w.clauses = append(w.clauses, clause)
	w.args = append(w.args, args...)
}

func (w *where) sql() string {
	if len(w.clauses) == 0 {
		return "1=1"
	}
	return strings.Join(w.clauses, " AND ")
}
