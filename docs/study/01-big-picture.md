# 1. The big picture

## Easy

When your browser visits a website, it sends a letter ("please give me this
page") and gets a letter back (the page). Normally the letters go straight
from your browser to the website.

Ouroboros is a **post office on your own desk**. You tell your browser: "send
every letter through my desk first." Now you can:

- **Read** every letter going out and coming back (History).
- **Hold** a letter, change what it says, then send it or throw it away
  (Intercept).
- **Copy** an old letter, change it, and send it again to see what the
  website answers (Repeater).
- **Keep a list** of the addresses you are *allowed* to write to, so you never
  bother a stranger by mistake (Scope).
- **Send scouts** to find out which other houses are on the street (Recon).
- **Have a clerk** check every letter for obvious mistakes, such as a password
  written on the envelope (the passive scanner).

Some letters come in locked envelopes (HTTPS). Ouroboros has its own seal, a
certificate authority that you choose to trust. With it, Ouroboros can open an
envelope, read the letter, and seal it again.

## Medium

### What kind of tool this is

An **intercepting proxy** is the main tool of web security testing. Burp
Suite, OWASP ZAP, Caido and mitmproxy are well-known examples. It sits between
a client and the servers it talks to, records the traffic, and lets a tester
change it.

### The packages

```text
cmd/ouroboros/        main.go (UI) · headless.go (CI) · mcp.go (MCP server)
                      setup.go, serve.go (flags, store, listener)
internal/
  model, msg          plain data; the events and commands that travel between parts
  bus                 non-blocking publish/subscribe
  proxy               HTTP, CONNECT, TLS, HTTP/2, WebSockets, the request pipeline
  intercept, scope    which messages pause; which hosts are allowed
  matchreplace        rewrite rules
  ext                 sandboxed Starlark extensions
  session             refresh a login before a request
  store, blob, query  SQLite and in-memory storage, compression, the filter language
  httpenc             undo gzip, deflate and zstd
  decode              make GraphQL, event streams, protobuf and gRPC readable
  engine              owns all of the above and wires them together
  audit               passive scanner
  report              findings as HTML, Markdown, SARIF or JSON, without credentials
  fuzzer              try many payloads in one position of a request
  repeater, recon     replay requests; run external discovery tools
  sitemap, logger     views built from finished flows
  codec, diff, sequencer, curl    Decoder, Comparer, token tests, curl export
  project             scope rules saved as files
  workspace, tui      pane manager; all the screens
  mcpserver, skill    access for AI agents
```

Two reasons for many small packages:

1. **Dependencies point one way.** `model` and `msg` sit at the bottom. The
   proxy uses `scope`, `store` and `intercept`. The engine uses the proxy. The
   UI uses the engine. The proxy never imports the UI.
2. **Interfaces at the seams make tests cheap.** The proxy accepts a
   `store.Store`, a `scope.Service` and an `intercept.Service`. A test hands it
   an in-memory store and a local `httptest` server, and needs no terminal, no
   database and no internet.

### One request's journey

You open `https://example.com/login` in a browser that uses the proxy.

1. **CONNECT.** The browser sends `CONNECT example.com:443`. Go's HTTP server
   calls `Proxy.ServeHTTP`, which calls `handleConnect`.
2. **Scope decision.** If the host is in scope, Ouroboros opens the
   encryption. Otherwise it copies bytes in both directions without reading
   them.
3. **Handshake.** Ouroboros answers `200 Connection Established` and completes
   a TLS handshake *as example.com*, with a certificate it signs on the spot.
   Browser and proxy also agree on HTTP/1.1 or HTTP/2.
4. **Capture.** Each request becomes a `Flow` with its own ID, and enters the
   pipeline in `exchange()`.
5. **Hooks.** Match & Replace, extensions and session rules may change it.
6. **Intercept.** If interception is on, the request waits for your decision.
7. **Upstream.** The request goes to the real server over a separate,
   verified TLS connection.
8. **Response.** The same steps in reverse: hooks, then the optional pause.
9. **Record.** The flow is saved to SQLite and a `FlowCompleted` event is
   published. The UI adds a row, the scanner checks the flow, and the site map
   grows.
10. **Reply.** The response is written to the browser.

### Why it stands out

| Ouroboros | Typical alternative |
|---|---|
| Terminal and keyboard only, with Vim-style panes; works over SSH | A desktop application |
| Scope decides what is decrypted; the Repeater and Recon ask before leaving it | Scope is only a display filter |
| One local SQLite file, no account | Projects synced to a server |
| AI agents query the data through a separate, read-only process | AI features inside the request path |
| A single Go binary without cgo | A runtime to install |

## In depth

### Rules the code relies on

1. **One goroutine owns the UI state.** Bubble Tea calls `Update` and `View` on
   a single goroutine. Everything else reaches the UI as a message.
2. **The proxy does not know the UI.** It publishes events on `internal/bus`,
   and `tui.Bridge` forwards them. The headless mode uses the same engine
   without any UI.
3. **Events carry snapshots.** The proxy publishes `flow.Snapshot()`, so a
   receiver never shares a flow that is still changing.
4. **Publishing never blocks.** Each subscriber has a bounded queue. If it is
   full, that subscriber loses the event and the loss is counted.
5. **The scope matcher is immutable.** Every change builds a new one and swaps
   it in atomically (chapter 5).
6. **"Unknown" is not "allowed".** Scope has three answers, and only
   `in_scope` counts as permission.
7. **What we keep never limits what we deliver.** History stores at most
   10 MiB of a body; the client always receives all of it.
8. **IDs are ULIDs.** They sort by creation time and need no coordination.

### Key types

| Concept | Type | Where |
|---|---|---|
| One exchange | `model.Flow`: ID, host, request, response, state, source, protocol, tags | `internal/model/model.go` |
| A request or response | `model.Message`: headers, body, and raw bytes when known | same |
| The proxy | `proxy.Proxy`, an `http.Handler` | `internal/proxy/proxy.go` |
| One client request | `inbound`; the answer goes to a `sink` | `internal/proxy/exchange.go` |
| Rewriting | `RequestHook`, `ResponseHook` | `internal/proxy/hooks.go` |
| Events | `bus.Bus` | `internal/bus/bus.go` |
| The core | `engine.Engine` | `internal/engine/engine.go` |
| Scope | `scope.Manager`, `scope.Matcher` | `internal/scope/` |
| Storage | `store.Store`, `SQLiteStore`, `MemoryStore` | `internal/store/` |
| UI | `tui.AppModel`, `workspace.Manager` | `internal/tui/`, `internal/workspace/` |

A flow moves through these states:
`pending → intercepted → completed`, `dropped` or `failed`.

### Start-up and shutdown

`main` recognizes the subcommands `mcp` and `headless` first. For the UI it
then does the following, in this order:

1. Open the store.
2. Build the engine: event bus, scope, proxy, CA, Repeater, scanner,
   extensions and saved settings. The site map and logger are filled from the
   newest 20,000 stored flows.
3. Create the UI and connect it to the bus.
4. **Bind the port.** A busy port is reported while the terminal is still
   normal.
5. Send all log output to `ouroboros.log`, because stray text would damage the
   screen.
6. Run the UI until you quit.
7. Close the proxy, which wakes every paused request, and give the HTTP server
   five seconds to finish.

### Limits worth quoting

| What | Value |
|---|---|
| Body kept per message | 10 MiB; the rest is streamed through |
| Pause before a message is dropped | 5 minutes |
| TLS handshake, idle connection | 10 s, 30 s (HTTP/2: 2 min) |
| Wait for upstream response headers | 2 minutes |
| Leaf certificates | 512 cached, valid for 1 year |
| Repeater | 30 s, 10 MiB, 10 redirects |
| History table, memory store, Logger | 5,000, 10,000 and 10,000 flows |
| Scanner queue | 4,096 flows, 2 workers |
| Recon | 60 s per discovery tool, 30 s per enrichment tool |

There are no benchmarks in this repository. If someone asks how fast it is,
say that, and describe how you would measure it (chapter 11, Q30).

### What to do next (have an answer ready)

- **Stream ordinary bodies.** Bodies under 10 MiB are read completely before
  they are passed on, so the browser waits for the last byte.
- **Limit what is kept.** Nothing deletes old flows automatically.
- **Encrypt the database.** It holds cookies and tokens in clear text.
- **Support gRPC client and bidirectional streaming.**
- **Give session rules a screen.** Saved rules are applied, but the app has no
  way to create them.
- **Merge projects and presets.** Both store groups of scope rules.
