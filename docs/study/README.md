# Ouroboros: the study guide

This folder explains the whole Ouroboros repository, from "what is a proxy"
to the exact goroutines, certificates, SQL and bugs, so you can explain it
in an interview with confidence.

Every topic is told **three times**, each level going deeper:

| Level | Who it is for | What it gives you |
|---|---|---|
| **ELI10** | a curious 10-year-old | the picture: an analogy you can say in one breath |
| **ELI-Fresher** | a CS graduate in their first job | the concepts, the protocols, the "why" |
| **ELI-Professional** | a senior engineer interviewing you | the files, types, invariants, trade-offs, failure modes |

Read the ELI10 parts of every chapter first (an hour), then the Fresher
parts, then the Professional parts. In an interview, start an answer at the
Fresher level and go Professional when they lean in.

## Reading order

| # | Chapter | One line |
|---|---|---|
| 1 | [The big picture](01-big-picture.md) | what Ouroboros is, the packages, one request's journey, why it stands out |
| 2 | [Forward proxying: HTTP and CONNECT](02-http-proxy.md) | absolute-form requests, hop-by-hop headers, tunnels, hijacking |
| 3 | [TLS interception and the CA](03-tls-mitm.md) | how HTTPS is opened: a private CA, per-host certificates, SNI |
| 4 | [Intercept: pausing a live request](04-intercept.md) | a goroutine parked on a channel, forward / drop / edit |
| 5 | [Scope: what you are allowed to touch](05-scope.md) | rules → anchored regexes, priority, presets, an atomic swap |
| 6 | [Storage: SQLite in WAL mode](06-storage.md) | the Store interface, schema, migrations, why one connection |
| 7 | [The terminal UI](07-tui.md) | Bubble Tea's Elm loop, the pane tree, overlays, safe rendering |
| 8 | [Repeater, Recon and the Advisor skill](08-repeater-recon-advisor.md) | replaying requests, a two-phase tool pipeline, AI kept out of the UI |
| 9 | [Concurrency: who owns what](09-concurrency.md) | every goroutine, every channel, every lock, and the data race we fixed |
| 10 | [Bugs we hit](10-bugs-war-stories.md) | the war stories, plus six bugs found while writing this, proven and fixed |
| 11 | [Interview questions](11-interview-questions.md) | questions an interviewer may ask, with answers at each level |
| 12 | [Glossary and cheat sheet](12-glossary-cheatsheet.md) | terms, numbers to remember, the 30-second and 2-minute pitches |
| 13 | [The MCP server](13-mcp-server.md) | `ouroboros mcp`: any LLM agent gets read-only, redacted, injection-safe access to traffic (read after 8) |

## Facts to have at your fingertips

- **What:** a terminal-first HTTP/HTTPS intercepting proxy and security
  workbench in Go: capture traffic, inspect it, pause and edit live
  requests, replay them, keep everything inside an authorised **scope**,
  and run external recon tools. Think "a small Burp Suite / Caido that
  lives in your terminal". LLM agents reach the captured traffic
  through a built-in **MCP server** (`ouroboros mcp`, chapter 13).
- **Size:** about 16,300 lines of Go in 20 packages (about 12,450 of them
  non-test, 3,850 test); 135 test functions. 32 commits between
  2026-08-06 and 2026-08-21; the MCP server (about 2,000 lines of Go plus
  680 of tests) was added on 2026-12-02 and is not yet committed. Started under the name **Sentinel**, renamed
  to Ouroboros on 2026-08-07.
- **Stack:** Go 1.26, Bubble Tea v2 + Bubbles v2 + Lip Gloss v2 (Charm's
  TUI libraries), `modernc.org/sqlite` (SQLite compiled to pure Go, so no
  cgo), `oklog/ulid` for sortable IDs, the official MCP Go SDK
  (`modelcontextprotocol/go-sdk` v1.9.0). Everything else is the standard
  library: `net/http`, `crypto/tls`, `crypto/x509`, `os/exec`.
- **Default listener:** `:8080` (all interfaces; see chapter 2 for why
  that matters). Data in `~/.config/ouroboros/` (`ouroboros.db`, `ca.pem`,
  `ca-key.pem`, `projects/`).
- **Verification state (2026-12-02, after the bug fixes and the MCP
  server):** `go vet ./...` clean; `go test ./...` and
  `go test -race ./...` pass in all 13 packages that have tests.

## Where the facts come from

Everything here is taken from the code, the tests and `git log`. There is
no design-decisions log in this repo (unlike Flash's `DECISIONS.md`), so
the "why" behind a choice is taken from commit messages and code comments,
and is cited by commit hash (for example "`906eb30`").

Files worth knowing exist:

- `cmd/ouroboros/main.go`: wiring. Read this first; it is 163 lines and
  shows every component and how they connect.
- `internal/proxy/{proxy,mitm,ca,signer}.go`: the proxy engine.
- `internal/scope/{matcher,manager}.go`: the scope engine.
- `internal/tui/app.go`: the top-level UI model and all key routing.
- `cmd/ouroboros/mcp.go` + `internal/mcpserver/`: the MCP server
  (chapter 13), the recommended way for agents to read traffic.
- `skills/ouroboros-advisor/`: the older AI-agent skill (`SKILL.md`,
  `query.sh`), kept for agents without MCP.

Chapter 10 ends with **six bugs found while writing this guide**. Each one
was reproduced with a throwaway test, then fixed test-first with a
regression test (2026-12-02). Knowing them, how they were found and how
they were fixed is strong interview material.
