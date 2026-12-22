# 12. Glossary and cheat sheet

## Easy

### The 30-second pitch

> Ouroboros is an intercepting proxy for web security testing that runs in the
> terminal, written in Go. It sits between a browser and the web, opens HTTPS
> with its own certificate authority, and records everything in a local SQLite
> file. You can pause, edit and replay requests. The scope decides what gets
> decrypted at all. AI agents can query the recorded traffic through a separate
> read-only server, so no model ever sits in the path of a request.

## Medium

### The two-minute walkthrough (draw this)

```text
browser ──► 127.0.0.1:8080   net/http server, one goroutine per connection
              │
              ├─ GET http://…  ─────────────────────────────┐
              └─ CONNECT host:443                           │
                   ├─ not in scope → tunnel, copy bytes     │
                   └─ in scope → TLS with our certificate   │
                        ├─ HTTP/1.1 loop ───────────────────┤
                        └─ HTTP/2 streams ──────────────────┤
                                                            ▼
exchange():  capture → hooks → pause? → upstream → hooks → pause? → record → reply
                                                            │
                           SQLite (WAL) ◄── save ───────────┤
                                                            └──► event bus
                                                                   ├─ UI
                                                                   ├─ scanner
                                                                   └─ logger, site map

AI agent ◄── stdio ──► ouroboros mcp ── query-only ──► the same SQLite file
```

Say these four sentences while drawing:

1. "All protocols end up in one function, `exchange`."
2. "What I store is limited to 10 MiB. What I deliver is not."
3. "The proxy publishes events and never waits for the UI."
4. "The agent reads the database from another process."

## In depth

### Numbers to remember

| What | Number |
|---|---|
| Code | about 28,500 lines, plus 13,300 lines of tests |
| Tests | 450 test functions in 32 of 37 packages |
| Commits | 55, from 2026-08-06 to 2026-12-22 |
| Listener | `127.0.0.1:8080` |
| Kept per body, per WebSocket message | 10 MiB, 1 MiB |
| Pause before dropping | 5 minutes |
| TLS handshake, idle connection, upstream headers | 10 s, 30 s, 2 min |
| CA, leaf certificate | ECDSA P-256; 10 years, 1 year |
| Certificate cache | 512, renewed 24 h before expiry |
| Upstream connections | 100 idle, 10 per host, closed after 90 s |
| Repeater | 30 s, 10 MiB, 10 redirects |
| Fuzzer | 10 requests/s, 5 workers (max. 500 and 32); 3 baseline requests; 64 MiB of responses kept |
| WebSocket resend | 5 s for the first reply, 1 s of silence, 10 s in all, 200 replies |
| Scanner | 10 checks, 2 workers, queue of 4,096 |
| History, memory store, Logger | 5,000, 10,000 and 10,000 flows |
| Preview, viewer, unpacked for display | 8 KiB, 256 KiB, 1 MiB |
| SQLite | WAL, 1 connection, 3 migrations |
| Recon | 5 tools; 60 s and 30 s; cache of 64 targets for 15 min |
| Extensions | 5 million steps, 2 s per call |
| MCP server | 15 tools, 11 resources, 3 prompts |
| MCP limits | 50 rows (max. 500), 16 KiB of body (max. 1 MiB), 5,000 flows scanned |

### Glossary: the web

| Term | Meaning |
|---|---|
| **Forward proxy** | A server that clients send their requests through |
| **Intercepting proxy** | A forward proxy that records traffic and can change it |
| **Absolute-form** | A request line with the whole URL, used toward a proxy |
| **CONNECT** | The method that asks a proxy for a tunnel |
| **Hop-by-hop header** | A header meant for one connection, which a proxy must remove |
| **Chunked** | Sending a body in pieces, without knowing its length beforehand |
| **Trailer** | A header sent after the body |
| **Server-sent events** | A response that stays open and delivers messages |
| **Flow** | One recorded request with its response |

### Glossary: TLS

| Term | Meaning |
|---|---|
| **MITM** | "Man in the middle": ending an encrypted connection and starting a new one |
| **CA** | Certificate authority: signs certificates that clients trust |
| **Leaf certificate** | The certificate of a single host |
| **SNI** | The host name a client asks for in the handshake |
| **SAN** | The field in a certificate that holds the host name |
| **ALPN** | How both sides agree on HTTP/1.1 or HTTP/2 |
| **Certificate pinning** | An app accepts only certain keys |

### Glossary: Go and concurrency

| Term | Meaning |
|---|---|
| **Hijack** | Taking the raw connection from the HTTP server |
| **Half-close** | "I'm done sending, but I'm still listening" |
| **`io.MultiReader`** | Several sources read as one, back to back |
| **Data race** | Two goroutines use the same memory at once, and at least one writes |
| **Check-then-act** | Something changes between the check and the action |
| **Confinement** | Only one goroutine may touch certain data |
| **Copy-on-write** | Publish a changed copy instead of changing the original |
| **`atomic.Pointer`** | A pointer that can be replaced safely while others read it |
| **LRU cache** | When full, it drops what was not used for the longest time |
| **Elm architecture** | State, `Update` and `View`; the design of Bubble Tea |

### Glossary: storage

| Term | Meaning |
|---|---|
| **WAL** | Write-ahead log: reading and writing at the same time |
| **Upsert** | Insert, or update if the row already exists |
| **Migration** | A numbered change to the database schema |
| **FTS5, trigram** | SQLite's text index, built on sequences of three characters |
| **Keyset paging** | "Continue after this ID" instead of "skip 5,000 rows" |
| **ULID** | An ID that sorts by creation time |
| **`query_only`** | A SQLite setting that rejects every write |

### Glossary: security

| Term | Meaning |
|---|---|
| **Scope** | The hosts you are allowed to test |
| **Fail closed** | When something is broken, forbid instead of allow |
| **Passive scan** | Checking recorded traffic without sending anything |
| **Fuzzing** | Sending many variations of an input to see what reacts differently |
| **IDOR** | Reading someone else's data by changing an ID |
| **SSRF** | Making a server send a request for you |
| **Argument injection** | Input that a program mistakes for an option |
| **Prompt injection** | Instructions for an AI, hidden in data |
| **MCP** | A standard way to give AI applications tools and data |
| **SARIF** | A standard JSON format for the results of analysis tools |
| **Redaction** | Replacing secrets before showing data |

### Where to find it in the code

| Topic | File |
|---|---|
| Start-up | `cmd/ouroboros/main.go`, `internal/engine/engine.go` |
| Request pipeline | `internal/proxy/exchange.go` |
| CONNECT, tunnels, waiting | `internal/proxy/proxy.go` |
| Inside TLS, HTTP/2 | `internal/proxy/mitm.go` |
| CA and certificates | `internal/proxy/ca.go`, `signer.go` |
| WebSockets | `internal/proxy/websocket.go`, `internal/repeater/websocket.go` |
| Upstream TLS, proxy password | `internal/proxy/upstream_tls.go`, `auth.go` |
| Body viewers | `internal/decode/` |
| Scope | `internal/scope/matcher.go`, `manager.go` |
| Database | `internal/store/sqlite.go`, `sqlite_flows.go` |
| Filter language | `internal/query/` |
| Events | `internal/bus/bus.go`, `internal/tui/bridge.go` |
| UI root and keys | `internal/tui/app.go`, `app_keys.go` |
| Safe display | `internal/tui/httpfmt.go` |
| Reports | `internal/report/report.go`, `redact.go`, `sarif.go` |
| Fuzzer | `internal/fuzzer/attack.go`, `compare.go`, `template.go` |
| Scanner | `internal/audit/audit.go`, `checks.go` |
| MCP server | `internal/mcpserver/` |

### A study plan for one week

| Day | What to do |
|---|---|
| 1 | Read every **Easy** section and all of chapter 1. Say the 30-second pitch aloud five times. |
| 2 | Chapters 2 and 3. Run `curl -v -x http://127.0.0.1:8080 --cacert ~/.config/ouroboros/ca.pem https://example.com` and explain every line. |
| 3 | Chapters 4 and 5. Explain the pause and the scope check at a whiteboard. |
| 4 | Chapters 6 and 7. Open the database with `sqlite3 -readonly` and look at the tables. |
| 5 | Chapters 8 and 9. Draw the table of goroutines from memory. |
| 6 | Chapter 10. Tell four stories aloud, two minutes each. |
| 7 | Chapters 11 and 13. Answer every question aloud and mark the weak ones. |
| After that | The exercises in chapter 14. |
