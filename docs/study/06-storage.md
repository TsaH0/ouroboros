# 6. Storage: SQLite in WAL mode

## Easy

Everything Ouroboros sees goes into **one notebook file** on your computer,
`~/.config/ouroboros/ouroboros.db`. The notebook has a useful property called
WAL: one person can write new lines while others read. That is how an AI helper
can read your traffic while Ouroboros keeps recording.

At the back of the notebook is an index, like the one in a schoolbook. It finds
every page that contains a certain word without reading all the pages.

## Medium

### One interface, two implementations

The rest of the program uses the `store.Store` interface. It covers flows,
WebSocket messages, findings, scope rules, presets, Recon runs, analyses and
settings.

- **`SQLiteStore`** is the default: a real file.
- **`MemoryStore`** (`--memory`) uses maps and slices behind a mutex. It keeps
  the newest 10,000 flows. Most tests use it too.

### Why SQLite

- One file and no server to run.
- Another process, the MCP server, can query it with ordinary SQL.
- Your history survives a restart.
- `modernc.org/sqlite` is SQLite translated to Go. No C compiler is needed, so
  `go install` works everywhere. It is slower than the C version, which
  matters little at the speed a person browses.

### The tables

| Table | Content |
|---|---|
| `flows` | One row per exchange: metadata and headers, **no bodies** |
| `flow_bodies` | The bodies and raw bytes, compressed with zstd |
| `flows_fts` | Full-text index over URL, headers and bodies |
| `ws_messages` | WebSocket messages |
| `findings` | What the passive scanner found |
| `scope_rules`, `scope_presets` | Scope |
| `recon_runs` | Results of Recon, as JSON |
| `settings` | Saved options, by key |
| `analyses` | AI analyses from earlier versions; nothing writes them now |
| `schema_migrations` | Which migrations have run |

Why are bodies in a separate table? The History list shows thousands of flows
but no bodies. When both were in one table, opening the list loaded every body
into memory. Now the list reads only `flows`, and `GetFlow` fetches a body when
you open a flow.

### Searching

The filter language (`host:api status:4xx body~"token"`) is parsed once, by
`internal/query`, and used in two ways:

- `SQL()` turns it into a `WHERE` clause for stored flows.
- `Match()` tests a live flow in memory.

Two implementations of one language can disagree. `TestRandomQueriesAgree`
generates random queries and requires the same answer from both.

Text searches use SQLite's FTS5 with the **trigram** tokenizer. It indexes every
sequence of three characters, so it finds text in the middle of a word, which
is what you need for tokens and IDs. The price: search text must have at least
three characters. Shorter searches return a clear error.

## In depth

### Connection settings

| Setting | Meaning | Why |
|---|---|---|
| `journal_mode=WAL` | New data goes to a log; readers use a snapshot | The MCP server reads while the proxy writes |
| `busy_timeout=10000` | Wait up to 10 s for a lock | Another process may hold it briefly |
| `synchronous=NORMAL` | Sync to disk at checkpoints, not at every commit | Much faster. A power cut may lose the last flows but cannot corrupt the file |
| `foreign_keys=1` | Enforce references | Deleting a flow deletes its bodies |
| `SetMaxOpenConns(1)` | One connection in the process | SQLite allows only one writer anyway |

The last one has a cost. All database work in the process queues for a single
connection, so a slow query delays the saving of new flows.

### Saving a flow twice

An intercepted flow is saved when it pauses and again when it finishes. The
second save must update the first one:

```sql
INSERT INTO flows (...) VALUES (...)
ON CONFLICT(id) DO UPDATE SET ... RETURNING rowid
```

`INSERT OR REPLACE` looks simpler but is wrong here. It deletes the old row
first, which would also delete the bodies through the foreign key, and the new
row could get a different `rowid`, leaving its search entry orphaned.

Metadata, bodies and index entry are written in one transaction, so a flow is
never half saved.

### Migrations

`schema_migrations` holds the version. On start, each newer migration runs in
its own transaction together with its version number. SQLite can roll back
schema changes, so a failed migration leaves nothing behind.

There are three: the first tables, the scope presets, and version 3, which
moved all bodies to `flow_bodies`, compressed them and built the index.
`TestMigrationFromV2MovesBodies` runs it on an old database.

Migrations are never edited once released. That is why the unused tables
`technologies` and `vulnerabilities` still exist.

### ULIDs as keys

A ULID is a 48-bit timestamp followed by 80 random bits, written as 26
characters.

- **Compared with auto-increment numbers:** an ID exists before the first
  database write. The proxy needs it immediately, to key the intercept
  channel.
- **Compared with random UUIDs:** ULIDs sort by time, so sorting by ID gives
  the order of capture, and new entries go to the end of the index.

`ulid.Make()` also keeps the order of IDs made within the same millisecond.
Paging depends on it: "the next 50 flows before this ID" must not skip any.
Paging by key instead of `OFFSET` also stays fast deep in the list, and new
flows don't shift the pages.

The UI shows the last eight characters, because the first ones are the same for
flows captured close together.

### Compression

`internal/blob` compresses a flow's bodies with zstd when at least one of them
benefits. Bodies below 64 bytes are stored as they are. The codec is stored
beside the data. When decoding, output is limited to 64 MiB, so a manipulated
database cannot fill the memory.

This is separate from HTTP's own `Content-Encoding`. A gzipped response is
stored exactly as it arrived. For the search index, `internal/httpenc` unpacks
it, up to 256 KiB per message.

### Protecting the file

The database holds cookies and tokens in clear text. Three measures:

- **Private from the start.** The file is created with mode 0600 before SQLite
  opens it. SQLite itself would have let other users read it.
- **Wiping really wipes.** Deleting rows only marks space as free. `ClearFlows`
  then runs `VACUUM` and empties the write-ahead log. If another process
  prevents that, it reports `ErrNotCompacted`.
- **Errors are reported.** If a flow can't be saved, the traffic continues and
  the error goes to the log. It used to be ignored.

### Weaknesses to volunteer

| Issue | Consequence |
|---|---|
| No limit on history | The file grows until you wipe it |
| No encryption | A copy of the file gives away every credential in it |
| Saving happens on the request's goroutine | A slow disk slows down browsing |
| No complete contract test for both stores | Only searching and paging are tested against both |

### Tests to know

| Test | Protects |
|---|---|
| `TestResaveKeepsBodiesAndSingleFTSRow` | The upsert |
| `TestQueryParitySQLiteVsMemory`, `TestRandomQueriesAgree` | One filter language, two engines |
| `TestKeysetPaginationVisitsEveryFlowOnce` | Paging |
| `TestClearedTrafficLeavesTheFile` | Wiping |
| `TestDatabaseIsPrivateAndPathIsLiteral` | File mode and odd paths |
| `TestListRecentFlowsIsPartialAndBounded` | No bodies in lists |
