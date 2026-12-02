# 12. Glossary and cheat sheet

## The 30-second pitch

> Ouroboros is a terminal-first intercepting proxy for web security
> testing, written in Go. It decrypts HTTPS with its own certificate
> authority, but only for hosts in an authorised scope; lets you pause,
> edit and replay live requests; and stores everything in a local SQLite
> database in WAL mode. Scope is a copy-on-write matcher shared lock-free
> with the proxy's goroutines. AI triage is deliberately outside the UI:
> a built-in MCP server gives any LLM agent read-only, credential-redacted
> tools over the same database, so nothing in the proxy ever waits on a
> model.

## The 2-minute walkthrough (draw this)

```text
 browser ──► :8080  net/http Server (goroutine per connection)
                │
                ├─ GET http://...  → handleHTTP ─┐
                └─ CONNECT host:443               │
                     ├─ out of scope / no CA → blind tunnel (io.Copy ×2)
                     └─ in scope → Hijack → TLS server (leaf signed for SNI by our CA)
                                    → loop: http.ReadRequest ─┐
                                                              ▼
                     intercept? ── yes → chan(1) in sync.Map, select{decision, 5 min}
                                                              ▼
                     http.Transport.RoundTrip (upstream TLS verified normally)
                                                              ▼
                     store.SaveFlow (SQLite WAL, 1 conn)  +  program.Send(FlowCompleted)
                                                              ▼
 Bubble Tea event loop (one goroutine): Update → workspace panes → View
     History · Intercept queue · Scope · Recon · floating Detail/Repeater

 scope.Manager: rules ─compile─► immutable Matcher ─atomic.Pointer─► proxy reads lock-free
 recon.Engine:  phase 1 (subfinder, gau, waybackurls, whatweb) ∥  → phase 2 (searchsploit)
 MCP server:    agent ⇄ stdio JSON-RPC ⇄ ouroboros mcp → query_only SQL → same DB file
                 13 read-only tools · 11 resources · 3 prompts · credentials redacted
 Advisor skill: agent → query.sh → sqlite3 (read) → same DB file   (legacy)
```

## Numbers to remember

| What | Number |
|---|---|
| Code | ≈ 16,300 lines Go (≈ 12,450 non-test), 20 packages |
| Tests | 135 test functions, 13 packages, all pass with `-race` |
| MCP server | 13 tools, 11 resources, 3 prompts; 20 test functions |
| MCP bounds | 50 / 500 rows, 16 KiB / 1 MiB body, 5,000 flows scanned, 4 read connections |
| History | 32 commits, 2026-08-06 → 2026-08-21; renamed from Sentinel 2026-08-07 |
| Listener | `:8080` (all interfaces) |
| Intercept timeout | 5 min → dropped |
| TLS handshake / idle read | 10 s / 30 s |
| CA / leaf | ECDSA P-256; 10 years / 1 year; `MaxPathLen 0` |
| Upstream pool | 100 idle, 10 per host, 90 s idle |
| Repeater timeout | 30 s |
| Recon timeouts | 60 s discovery, 30 s enrichment, 120 s default |
| Recon progress buffer | 32, non-blocking sends (a full buffer used to hang the 4th run) |
| Body preview | 4 KB, binary → hex dump |
| Floating overlay | 84 % × 86 % of the screen |
| SQLite | WAL, `busy_timeout` 10 s, `synchronous=NORMAL`, 1 connection, 2 migrations |
| Endpoint scores | Admin 100, Auth 90, GraphQL 80, Upload 75, Swagger 70, Debug 65, Config 60, API 50 |

## Glossary

| Term | Meaning |
|---|---|
| **Forward proxy** | A server clients send requests *through*, configured in the client |
| **Intercepting proxy** | A forward proxy that records and can modify traffic (Burp, ZAP, Caido, mitmproxy) |
| **Absolute-form** | `GET http://host/path` request line used when talking to a proxy |
| **CONNECT** | Method asking the proxy for a raw TCP tunnel to `host:port` |
| **Hop-by-hop header** | Connection-specific header a proxy must not forward |
| **Hijack** | Taking the raw TCP connection from `net/http` |
| **MITM** | Man-in-the-middle: terminating TLS with your own cert and re-encrypting |
| **CA** | Certificate authority; signs certificates clients trust |
| **Leaf certificate** | End-entity cert for one host, signed by a CA |
| **SNI** | Hostname the client sends in the TLS ClientHello |
| **SAN** | Subject Alternative Name: where hostnames/IPs go in a cert |
| **ALPN** | TLS extension choosing `h2` or `http/1.1` |
| **Certificate pinning** | A client accepting only specific keys, defeating MITM |
| **Flow** | One captured request + response with metadata |
| **Intercept** | Pausing a request for a human to forward, edit or drop |
| **Repeater** | Re-sending a captured request with edits |
| **Scope** | The set of targets you are authorised to test |
| **Preset** | A named group of scope rules |
| **Tri-state scope** | in scope / out of scope / unknown (unknown ≠ allowed) |
| **RE2** | Go's regex engine: linear time, no backtracking |
| **Copy-on-write / RCU** | Readers use an immutable snapshot; writers publish a new one atomically |
| **`atomic.Pointer`** | Lock-free load/store of a pointer with happens-before guarantees |
| **`sync.Map`** | Concurrent map optimised for disjoint keys written once |
| **Data race** | Unsynchronised concurrent access with at least one write |
| **Elm architecture** | Model + Update(msg) + View; Bubble Tea's design |
| **Cmd / Msg** | Bubble Tea: async work and the message it produces |
| **Confinement** | State owned by one goroutine; others communicate by messages |
| **WAL** | SQLite write-ahead log: concurrent readers with one writer |
| **ULID** | 128-bit, time-sortable, base-32 ID |
| **Upsert** | Insert or update by key (`INSERT OR REPLACE`) |
| **Recon** | Reconnaissance: discovering hosts, URLs, technologies |
| **Provider** | One recon tool behind the `ReconProvider` interface |
| **Argument injection** | User input starting with `-` parsed as a CLI option |
| **Prompt injection** | Instructions hidden in data that steer an LLM agent |
| **Agent skill** | Instructions + scripts an AI agent loads to use a tool |
| **MCP** | Model Context Protocol: JSON-RPC standard for LLM apps to use tools, resources and prompts from a server |
| **Tool / Resource / Prompt** | MCP primitives controlled by the model / the application / the user |
| **stdio transport** | Client runs the server as a child process; newline-delimited JSON on stdin/stdout |
| **Structured content** | Typed JSON tool output, described by the tool's output schema |
| **Tool annotations** | Hints like `readOnlyHint`; advisory, never a security boundary |
| **`query_only`** | SQLite pragma that rejects all writes on a connection |
| **`LIKE` escaping** | Treating `%` and `_` in user input as literals (`ESCAPE '\'`) |
| **IDOR** | Insecure direct object reference: reading another user's object by changing its ID |

## Files to be able to point at

| Topic | File |
|---|---|
| Wiring | `cmd/ouroboros/main.go` |
| Plain HTTP, CONNECT, tunnels, intercept wait | `internal/proxy/proxy.go` |
| MITM loop, framing, handshake errors | `internal/proxy/mitm.go` |
| CA generation, legacy migration | `internal/proxy/ca.go` |
| Leaf signing, cert cache | `internal/proxy/signer.go` |
| Intercept rules | `internal/intercept/service.go` |
| Scope compile + match | `internal/scope/matcher.go` |
| Scope manager, presets, atomic swap | `internal/scope/manager.go` |
| Store interface | `internal/store/store.go` |
| SQLite, schema, migrations | `internal/store/sqlite.go` |
| Repeater | `internal/repeater/service.go` |
| Recon engine, normalisation | `internal/recon/{engine,normalize}.go` |
| UI root, key routing | `internal/tui/app.go` |
| Safe body rendering | `internal/tui/detail.go` |
| Pane tree | `internal/workspace/{layout,manager}.go` |
| Skill installer | `internal/skill/installer.go` |
| MCP subcommand | `cmd/ouroboros/mcp.go` |
| MCP tools, triage, redaction | `internal/mcpserver/{server,triage,inspect}.go` |
| MCP DB handle, SQL safety | `internal/mcpserver/db.go` |
| Agent queries (legacy) | `skills/ouroboros-advisor/scripts/query.sh` |

## A study plan (one week)

| Day | Do |
|---|---|
| 1 | Every ELI10 + chapter 1 fully. Read `main.go`. Say the 30-second pitch out loud 5 times. |
| 2 | Chapters 2–3. Draw CONNECT → hijack → TLS → loop from memory. Run `curl -x http://127.0.0.1:8080 https://example.com --cacert ca.pem -v` and read every line. |
| 3 | Chapters 4–5. Explain the intercept channel and the scope matcher on a whiteboard. |
| 4 | Chapters 6–7. Open the database with `sqlite3` and run three `query.sh` commands. |
| 5 | Chapters 8–9. Draw the goroutine/ownership table from memory. |
| 6 | Chapter 10. Tell 4 war stories and 2 of the bugs found while writing the guide out loud, 2 minutes each. |
| 7 | Chapter 11. Answer every question out loud; mark weak ones; reread their chapters. |
| 7+ | Chapter 13. Run `claude mcp add ouroboros -- ouroboros mcp`, ask the agent to triage a capture, and explain each tool call it makes. |
