# 1. The big picture

## ELI10

When your browser visits a website, it sends a letter ("please give me
this page") and gets a letter back (the page). Normally the letters go
straight from your browser to the website.

Ouroboros is a **post office you set up on your own desk**. You tell your
browser: "send every letter through my desk first." Now you can:

- **Read** every letter going out and coming back (HTTP History).
- **Hold** a letter before it leaves, change what it says, then send it
  or throw it away (Intercept).
- **Photocopy** an old letter, change it, and send it again to see what
  the website answers (Repeater).
- **Keep a list** of which addresses you are *allowed* to send letters to,
  so you never bother a stranger's house by mistake (Scope).
- **Send scouts** to find out what other houses are on the same street
  (Recon).

Some letters are in locked envelopes (HTTPS). Ouroboros has its own
"master key" (a certificate authority) that you choose to trust, so it
can open the envelope, read it, and seal it again in a new envelope.

## ELI-Fresher

### What kind of tool

An **intercepting proxy** is the main tool of web security testing
(Burp Suite, OWASP ZAP, Caido, mitmproxy are the well-known ones). It sits
between a client (your browser) and servers, records every request and
response, and lets a tester modify traffic. Ouroboros is one of these,
built to live entirely in a terminal, store everything locally in SQLite,
and keep **scope** (the set of targets you are authorised to test) close to
every action.

### The packages

```text
ouroboros/
├── cmd/ouroboros/main.go     wiring: flags, store, scope, proxy, TUI, recon; starts the server
├── cmd/ouroboros/mcp.go      `ouroboros mcp` subcommand: MCP server over stdio
├── internal/
│   ├── model/                plain data: Flow, Message, FlowState, ScopeStatus, Analysis
│   ├── msg/                  messages between proxy and UI (FlowStarted, FlowCompleted, Forward, Drop...)
│   ├── proxy/                the HTTP proxy, CONNECT tunnels, TLS MITM, CA + certificate signer
│   ├── intercept/            "should this flow be paused?" rules
│   ├── scope/                scope rules, compiled matcher, presets, thread-safe manager
│   ├── store/                Store interface; SQLite (WAL) and in-memory implementations
│   ├── repeater/             replay a captured request with edits, scope-checked
│   ├── project/              save/load a scope rule set as a JSON file
│   ├── recon/                recon engine: run external tools, normalise, dedupe, score
│   │   └── providers/        subfinder, gau, waybackurls, whatweb, searchsploit
│   ├── workspace/            generic pane manager: a binary tree of splits
│   ├── tui/                  all the screens: history, intercept queue, detail, repeater, scope, recon
│   ├── mcpserver/            MCP server: 13 read-only tools, resources, prompts (chapter 13)
│   ├── skill/                embeds the Advisor skill and installs it on request
│   └── llm/                  LLM clients (OpenAI-compatible, Ollama, Gemini) — currently unused
└── skills/ouroboros-advisor/ the AI-agent skill: SKILL.md + query.sh (read-only SQL over the DB)
```

Why so many small packages? Two reasons worth saying out loud:

1. **Dependencies point one way.** `model` and `msg` depend on nothing.
   `scope`, `intercept`, `store` depend on `model`. `proxy` depends on
   those. Only `tui` and `main` see everything. The proxy never imports the
   UI package; it only knows how to *send a message*.
2. **Interfaces at the seams make testing cheap.** The proxy takes a
   `store.Store`, a `scope.Service` and an `intercept.Service`. Tests hand
   it an in-memory store and a hand-built scope manager and drive it with
   `httptest` servers: no database, no terminal, no network.

### One request's journey (HTTPS, intercept off)

You load `https://example.com/login` in a browser pointed at the proxy.

1. **CONNECT.** The browser sends `CONNECT example.com:443` to
   `127.0.0.1:8080`. Go's `http.Server` runs `Proxy.ServeHTTP` in a new
   goroutine; it sees the method is `CONNECT` and calls `handleConnect`.
2. **Scope decision.** A flow record is created with a **ULID** id and the
   host's scope status. If the CA is loaded *and* the host is in scope,
   the proxy will open the encryption (MITM); otherwise it just pipes
   bytes blindly (a tunnel).
3. **Hijack + handshake.** The proxy takes over the raw TCP connection
   (`Hijack`), answers `200 Connection Established`, and performs a TLS
   handshake *as example.com*, using a certificate it signs on the spot
   for that name with its own CA.
4. **Read the request.** Inside the TLS connection it reads plain HTTP
   requests in a loop (keep-alive). Each one becomes a **sub-flow**.
5. **Forward.** The request is copied (hop-by-hop headers removed) and
   sent to the real `https://example.com/login` through a shared
   `http.Transport`.
6. **Record.** The response body is read fully, the flow is marked
   `completed`, written to SQLite (`INSERT OR REPLACE`), and a
   `FlowCompleted` message is pushed into the UI with `program.Send`.
7. **Reply.** The response is re-framed as HTTP/1.1 with an exact
   `Content-Length` and written back to the browser.
8. **Draw.** The UI goroutine receives `FlowCompleted`, appends one row
   to every History pane, and Bubble Tea redraws.

With intercept on, between steps 4 and 5 the request's goroutine **parks**
on a channel until you press `f` (forward), `d` (drop) or edit and forward
(chapter 4).

### Why it stands out

| Ouroboros | Typical alternatives |
|---|---|
| **Terminal-first, keyboard-only**, vim-style keys and splits (`Ctrl+w s/v/c`). Runs over SSH. | Burp/ZAP are heavy GUI (Java) apps. |
| **Scope is enforced, not just displayed**: HTTPS is only decrypted for in-scope hosts; Repeater and Recon refuse out-of-scope targets unless you confirm. | Many tools treat scope as a filter on the display. |
| **Everything local**: one SQLite file, no account, no cloud. | Some modern tools sync projects to a server. |
| **AI is decoupled**: any LLM agent reads the database through a built-in MCP server (read-only, credentials redacted, every query parameterised); nothing in the UI waits on a model. | "AI features" bolted into the request path. |
| **Pure Go, single binary**, `go install` works; SQLite without cgo. | |
| **Recon tools wired in** through one small interface, with partial-failure reporting. | Usually separate scripts. |

## ELI-Professional

### Invariants the code relies on

1. **One goroutine owns UI state.** Bubble Tea calls `Update` and `View`
   on a single goroutine. Everything else talks to the UI only by
   `program.Send(msg)`.
2. **Proxy handlers never touch UI state.** They mutate their own `*Flow`,
   save it, and send a message carrying the pointer. The UI and the
   handler then share that pointer; this is safe only because the handler
   never writes to a flow after `finalizeFlow` sends `FlowCompleted`. (It
   also sends the pointer earlier, in `FlowStarted`, and keeps writing;
   that is harmless today only because no pane handles `FlowStarted`. See
   chapter 9.)
3. **The scope matcher is immutable.** Every change compiles a brand-new
   `Matcher` and swaps it in with `atomic.Pointer.Store`; readers never
   lock (chapter 5).
4. **Unknown is not "in scope".** `Status` is tri-state
   (`in_scope` / `out_of_scope` / `unknown`), and every enforcement point
   checks `== in_scope`.
5. **IDs are ULIDs**: 26-character, time-ordered, random-suffixed. Sorting
   by ID is sorting by creation time; no coordination needed between
   goroutines to generate them.

### Key types and where they live

| Concept | Type | File |
|---|---|---|
| One captured request/response | `model.Flow` (ID, host, scheme, `Request`, `Response *Message`, `State`, `ScopeStatus`, `Error`, `Duration`) | `internal/model/model.go` |
| A request or response | `model.Message` (method, URL, version, status, headers `map[string][]string`, body `[]byte`) | same |
| Flow lifecycle | `FlowState`: `pending → intercepted → completed / dropped / failed` | same |
| Proxy | `proxy.Proxy` (implements `http.Handler`) | `internal/proxy/proxy.go` |
| Paused-flow wake-up | `sync.Map` of flow ID → `chan InterceptResult` | same |
| CA | `proxy.CACert` (tls cert + parsed x509) | `internal/proxy/ca.go` |
| Scope rule | `scope.Rule` (kind host/path/url, mode literal/wildcard/regex, include/exclude, priority, preset) | `internal/scope/models.go` |
| Compiled scope | `scope.Matcher` (sorted `[]compiledRule`) | `internal/scope/matcher.go` |
| Scope owner | `scope.Manager` (`atomic.Pointer[Matcher]`) | `internal/scope/manager.go` |
| Persistence | `store.Store` interface; `SQLiteStore`, `MemoryStore` | `internal/store/` |
| UI root | `tui.AppModel` (Bubble Tea model) | `internal/tui/app.go` |
| Pane tree | `workspace.Manager`, `Layout`, `Pane`, `View` interface | `internal/workspace/` |
| Recon | `recon.Engine`, `ReconProvider`, `ReconSummary` | `internal/recon/` |

### The wiring (main.go), in order

```text
if os.Args[1] == "mcp": runMCP(...) and exit      // MCP server, chapter 13
flags (--install-ca, --install-skill, --proxy-addr, --db, --memory)
store      = SQLiteStore(~/.config/ouroboros/ouroboros.db)  or MemoryStore
scopeMgr   = scope.NewManager(store); Load(); if no rules: add "*" include
intercept  = Matcher(nil)                 // intercept nothing until 'I'
proxy      = proxy.New(store, nil, scopeMgr, intercept); SetCA(LoadOrGenerateCA())
app        = tui.NewAppModel(store, proxy, scopeMgr)
program    = tea.NewProgram(app); proxy.SetProgram(program)   // the back-channel
recon      = Engine(cache, runner, [subfinder, gau, wayback, whatweb, searchsploit])
go http.Server{Addr: ":8080", Handler: proxy}.ListenAndServe()
program.Run()                              // blocks until quit
server.Shutdown(5 s)
```

Note the circular dependency broken by a setter: the program needs the
model, the model needs the proxy, and the proxy needs the program to send
events. `SetProgram` closes the loop after construction.

### Numbers and limits worth quoting

| What | Value | Where |
|---|---|---|
| Intercept wait before auto-drop | 5 minutes | `proxy.go:163`, `mitm.go:179` |
| TLS handshake timeout | 10 s | `mitm.go:86` |
| Idle keep-alive read deadline inside MITM | 30 s | `mitm.go:128` |
| Blind tunnel dial timeout | 10 s | `proxy.go` `handleConnect` |
| Upstream transport | 100 idle conns, 10 per host, 90 s idle, no compression, no HTTP/2 | `proxy.go:63–69` |
| CA | ECDSA P-256, 10 years, `MaxPathLen 0` | `ca.go` |
| Leaf certs | ECDSA P-256, 1 year, cached per host for the process lifetime | `signer.go` |
| Repeater client timeout | 30 s | `repeater/service.go` |
| Recon per-provider timeouts | 60 s discovery, 30 s enrichment, 120 s default | `main.go`, `engine.go` |
| Body preview in the UI | 4 KB, hex dump for binary | `tui/detail.go:362` |
| SQLite | WAL, `busy_timeout` 10 s, `synchronous=NORMAL`, 1 open connection | `store/sqlite.go:27–32` |

There are no latency benchmarks in this repository. If asked "how fast",
say so honestly and describe how you would measure (chapter 11, Q30).

### What you would change next (have an answer ready)

- Fix the remaining issue found while fixing chapter 10's six bugs
  (a paused-flow Repeater send closes the wrong pane), and add a
  contract test shared by both `Store` implementations.
- **Stream bodies** instead of `io.ReadAll`: today a 2 GB download is held
  in memory twice (proxy + store) and WebSockets/SSE cannot work.
- **HTTP/2 and WebSocket** support in the MITM path.
- Bind to `127.0.0.1:8080` by default (the README says it does; the code
  listens on all interfaces).
- Delete or re-wire `internal/llm` (it has tests but no caller).
