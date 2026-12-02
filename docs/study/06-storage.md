# 6. Storage: SQLite in WAL mode

## ELI10

Everything Ouroboros sees goes into **one notebook file** on your computer
(`~/.config/ouroboros/ouroboros.db`). Each request is one line in the
notebook. The notebook has a special trick (WAL): one person can write
new lines while other people read old pages at the same time, so the AI
helper can read your traffic while Ouroboros keeps recording.

## ELI-Fresher

### One interface, two implementations

```go
type Store interface {
    SaveFlow, GetFlow, ListFlows, DeleteFlow, ClearFlows       // traffic
    LoadScopeRules, SaveScopeRule, DeleteScopeRule             // scope
    ListScopePresets, SaveScopePreset, DeleteScopePreset,
    LoadScopeRulesForPreset                                    // presets
    SaveRecon, ListRecon, GetRecon, SaveTechnology, SaveVulnerability
    SaveAnalysis, ListAnalyses                                 // AI results
    SaveSetting, GetSetting                                    // key/value
    Close() error
}
```

- `SQLiteStore` (default): a real database file.
- `MemoryStore` (`--memory`): maps and slices behind a `sync.RWMutex`; used
  by tests and for throwaway sessions.

The proxy, scope manager and UI all take the interface, never a concrete
type, so tests run without a disk.

The scope manager goes one step further: it declares its *own* small
interfaces (`scope.RuleStore`, `scope.PresetStore`) with only the methods
it needs, and discovers preset support with a type assertion
(`if ps, ok := store.(PresetStore)`). That is Go's "accept interfaces,
define them where they are used" idiom, and it means `scope` does not
import `store` (which would be a cycle, because `store` imports `scope`
for the `Rule` type).

### Why SQLite

- One file, zero configuration, no server process.
- Real SQL for agents: the MCP server (chapter 13) opens the same file
  from another process with a `query_only` connection, and the older
  `query.sh` skill runs `sqlite3` against it (chapter 8).
- Durable across restarts: History reloads persisted flows on start
  (`TestHistoryLoadsPersistedFlows`, `TestSQLiteStorePersistsAcrossReopen`).
- `modernc.org/sqlite` is SQLite **transpiled to Go**: no cgo, no C
  compiler needed, so `go install` works everywhere and cross-compiling is
  trivial. The cost is speed (it is slower than the C library), which does
  not matter at a proxy's write rates.

### The schema (main tables)

```text
flows            id (ULID, PK), start_time, duration_ns, client_addr, server_addr,
                 scheme, host, port, state, error, scope_status, tags (JSON), notes,
                 req_method, req_url, req_version, req_headers (JSON), req_body (BLOB),
                 resp_status, resp_version, resp_headers (JSON), resp_body (BLOB)
                 indexes: start_time, host
scope_rules      id, preset_id, kind, pattern, match_mode, action, enabled, priority, note, times
scope_presets    id, name UNIQUE, times
recon_runs       id, target, created_at, summary_json
technologies     run_id, name, version, confidence, host, source
vulnerabilities  run_id, cve, title, severity, exploit_ref, source
analyses         id, flow_id, kind, provider, model, summary, raw_json, created_at
settings         key PK, value
schema_migrations version PK, applied_at
```

A flow is **one row** with the request and response flattened into
columns. Headers are JSON text (a map of lists, because HTTP allows
repeated headers); bodies are BLOBs (exact bytes, binary-safe).

## ELI-Professional

### Connection string and pragmas

```go
dsn := "file:" + path +
  "?_pragma=journal_mode(WAL)" +
  "&_pragma=busy_timeout(10000)" +
  "&_pragma=foreign_keys(1)" +
  "&_pragma=synchronous(NORMAL)"
db.SetMaxOpenConns(1)
```

| Setting | What it does | Why here |
|---|---|---|
| `journal_mode=WAL` | Writes append to a write-ahead log; readers read a snapshot. One writer and many readers run **concurrently**. | `ouroboros mcp` and `query.sh` (other processes) read while the proxy writes. With the default rollback journal, readers would block writers. |
| `busy_timeout=10000` | Wait up to 10 s for a lock instead of failing at once with `SQLITE_BUSY`. | The external reader can briefly hold a lock (checkpoints). |
| `synchronous=NORMAL` | In WAL mode: fsync at checkpoints, not every commit. | Much faster writes; a power cut can lose the last transactions but **cannot corrupt** the database. Right trade-off for captured traffic. |
| `foreign_keys=1` | Enforce FK constraints. | Harmless; the schema declares no FKs today. |
| `SetMaxOpenConns(1)` | `database/sql` keeps one connection. | SQLite allows one writer anyway; a pool of writers would just fight over the lock (`SQLITE_BUSY`). One connection serialises all access inside the process. The cost: a slow `ListFlows` delays the next `SaveFlow`. |

### Upsert by `INSERT OR REPLACE`

`SaveFlow` is called more than once per flow (intercepted, then final;
failed, then final). `INSERT OR REPLACE` deletes the old row with the same
primary key and inserts the new one, so the last save wins. Subtle point:
REPLACE is delete-then-insert, so if anything referenced the row by
`rowid` or had `ON DELETE` triggers, they would fire. Nothing does here.
The modern alternative is
`INSERT ... ON CONFLICT(id) DO UPDATE SET ...`, which updates in place.

### Migrations

A tiny, hand-written migration runner (`migrate`):

1. `CREATE TABLE IF NOT EXISTS schema_migrations`.
2. Read `MAX(version)`.
3. For each migration with a higher version: begin a transaction, run its
   SQL, insert the version row, commit. Roll back on error.

Two migrations exist: V1 (all tables) and V2 (`ALTER TABLE scope_rules ADD
COLUMN preset_id`, the `scope_presets` table, two indexes). Running it
twice is a no-op (`TestSQLiteStore_MigrationIdempotent`). SQLite supports
transactional DDL, so a failed migration leaves no half-applied schema.

### Why ULIDs as primary keys

A ULID is 48 bits of millisecond timestamp + 80 bits of randomness,
encoded as 26 Crockford base-32 characters. Compared with alternatives:

- vs auto-increment integers: IDs are generated in the proxy goroutine
  **before** any database write (the flow needs an ID to be sent to the UI
  and to key the intercept channel), with no coordination.
- vs UUIDv4: ULIDs **sort by time**, so `ORDER BY id` ≈ capture order and
  B-tree inserts land at the end of the index (no random page splits).
- The UI shows the **last 8 characters** (`shortFlowID`): the random
  part, so collisions on screen are unlikely; the first characters
  (timestamp) would be identical for flows in the same millisecond.

(`proxy.newULID` passes `crypto/rand.Reader`; ULIDs made in the same
millisecond are not monotonic. Order within a millisecond is random; it
does not matter here because `ListFlows` sorts by `start_time`.)

### Time and nulls

Times are stored as RFC 3339 with nanoseconds in UTC (`TEXT`), which
sorts lexicographically in time order and is readable by `sqlite3`'s
`datetime()` in `query.sh`. Request/response columns are nullable;
`scanFlow` uses `sql.NullString` / `sql.NullInt64` and builds a
`*Message` only when the column is present, so "no response yet" stays
`nil` in Go.

### Things a reviewer would flag

| Issue | Detail |
|---|---|
| Errors swallowed | `finalizeFlow` ignores `SaveFlow` errors (`_ =`); `scanFlow` ignores `time.Parse` and `json.Unmarshal` errors. A full disk loses flows silently. |
| `ListFlows` loads every body | It selects `req_body` and `resp_body` for all rows to fill the History table, which shows neither. With large captures, start-up time and memory grow with total body bytes. A summary query (no bodies) plus `GetFlow` on open would fix it. |
| No retention | Nothing ever trims old flows. `D` wipes all; `C` only clears the screen. |
| Secrets at rest | Cookies, `Authorization` headers and bodies are stored in clear text. The directory is 0700 (which is what actually protects them), while the DB file itself is created with the process umask (typically 0644). Settings/analyses tables and `SaveSetting`/`SaveAnalysis` have no callers today. The README tells users to protect the file. |
| Two `Store` implementations, no shared contract test | `MemoryStore.SaveFlow` used to append duplicates while SQLite upserted (fixed, chapter 10 bug 6). A table-driven test running the same assertions on both stores would catch the next divergence. |
| `ClearFlows` ignores the second error | It also deletes `analyses` but discards that error. |
| Recon side tables | `SaveTechnology` / `SaveVulnerability` exist but nothing calls them; recon results are not persisted from the UI (`SaveRecon` is not called either). The session-only `recon.Cache` is the only store of recon results today. |
