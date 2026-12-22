# Ouroboros: the study guide

This guide explains Ouroboros from "what is a proxy?" down to its goroutines,
certificates, SQL and bugs. Its purpose is to prepare you to explain the
project in an interview, and to defend its design under follow-up questions.

Every numbered chapter has three levels:

| Level | What it gives you | How to practice |
|---|---|---|
| **Easy** | The problem and a plain-English picture | Explain it without naming a library |
| **Medium** | The parts involved and an example to trace | Draw the flow from memory |
| **In depth** | The code, the alternatives and the failure cases | Defend the trade-off and name a test |

Read all the **Easy** sections first; together they are the map. Then go
through **Medium** with the source open. Use **In depth** to prepare for
follow-up questions. Practice against local test servers and made-up data.

## Reading order

| # | Chapter | What it covers |
|---|---|---|
| 1 | [The big picture](01-big-picture.md) | What Ouroboros is, its packages, and one request's journey |
| 2 | [Forward proxying](02-http-proxy.md) | HTTP through a proxy, CONNECT, streaming, HTTP/2, WebSockets |
| 3 | [TLS interception](03-tls-mitm.md) | A private CA, certificates made on demand, SNI and ALPN |
| 4 | [Intercept](04-intercept.md) | Pausing a live request on a channel |
| 5 | [Scope](05-scope.md) | Rules, priorities, and an atomic swap |
| 6 | [Storage](06-storage.md) | SQLite in WAL mode, schema, migrations, full-text search |
| 7 | [The terminal UI](07-tui.md) | The Elm loop, the pane tree, and drawing hostile bytes safely |
| 8 | [The tools](08-repeater-recon-advisor.md) | Repeater, passive scanner, Recon, extensions, Advisor skill |
| 9 | [Concurrency](09-concurrency.md) | Every goroutine, channel and lock, and who owns what |
| 10 | [Bugs we hit](10-bugs-war-stories.md) | War stories: symptom, cause, fix, guard |
| 11 | [Interview questions](11-interview-questions.md) | Questions with short and deep answers |
| 12 | [Glossary and cheat sheet](12-glossary-cheatsheet.md) | Terms, numbers, pitches, a study plan |
| 13 | [The MCP server](13-mcp-server.md) | Letting an AI agent query the traffic safely |
| 14 | [Design lab](14-interview-readiness-and-design-lab.md) | Exercises that test whether you really understand it |
| 15 | [The fuzzer](15-fuzzer.md) | Rate limits, backpressure, cancellation, and telling odd responses from normal ones |
| 16 | [Reports and CI](16-reports-and-ci.md) | SARIF, removing credentials, and escaping text an attacker wrote |
| 17 | [Protocol depth](17-protocols.md) | Resending WebSocket messages, GraphQL, protobuf and gRPC viewers, client certificates |

## Facts to have at your fingertips

- **What it is:** an intercepting HTTP/HTTPS proxy for security testing, with
  a terminal UI, written in Go. Think of a small Burp Suite or Caido that
  runs over SSH.
- **Size:** about 28,500 lines of Go plus 13,300 lines of tests, in 37
  packages, with 450 test functions.
- **History:** 55 commits. The first ones date from 2026-08-06, under the
  name **Sentinel**; it became Ouroboros a day later. Large rounds of work
  followed on 2026-12-02 and from 2026-12-19 to 2026-12-22.
- **Stack:** Go 1.26. Bubble Tea, Bubbles and Lip Gloss v2 for the UI,
  `modernc.org/sqlite` for storage without cgo, `klauspost/compress` for
  zstd, Starlark for extensions, and the official MCP Go SDK. The proxy
  itself rests on the standard library: `net/http`, `crypto/tls` and
  `crypto/x509`.
- **Defaults:** the proxy listens on `127.0.0.1:8080`. All data lives in
  `~/.config/ouroboros/`.

## Where the facts come from

Everything here was checked against the code, the tests and `git log` on
2026-12-22. The repository has no log of design decisions, so reasons come
from commit messages and code comments, cited by commit hash such as
`906eb30`. Where no reason was written down, the guide gives an engineering
argument. In an interview, keep the two apart.

Good places to start reading code:

- `cmd/ouroboros/main.go`: how the parts are put together
- `internal/engine/engine.go`: the core that owns every tool
- `internal/proxy/exchange.go`: the path every request takes
- `internal/scope/manager.go`: the lock-free scope check
- `internal/tui/app.go`: the root of the UI
