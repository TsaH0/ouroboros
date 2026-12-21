# Ouroboros

<div align="center">

```text
  ___    ___  ___  ___      _
 / _ \ / __\/ _ \/ __\__ _(_)__
| | | / /  | | | / /  / // / _ \
| |_|/ /___| |_|/ /___/ _  /  __/
 \___/\____/\___/\____/_//_/\___|
```

**Terminal-native HTTP/HTTPS MITM intercepting proxy, Burp/Caido-style TUI workbench, and MCP server for authorized security testing.**

[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](https://go.dev/)
[![Release](https://img.shields.io/github/v/release/TsaH0/ouroboros)](https://github.com/TsaH0/ouroboros/releases)
[![MCP](https://img.shields.io/badge/MCP-Read--Only%20Server-6C47FF)](https://modelcontextprotocol.io)

</div>

---

## Overview

Ouroboros brings the core workflow of **Burp Suite** and **Caido** into a fast, keyboard-driven terminal UI with zero JVM overhead and a local SQLite WAL traffic store. Capture HTTP/HTTPS traffic, search and inspect live Request/Response pairs, pause and modify requests in-flight, replay with a side-by-side Repeater, run modular recon pipelines, and connect any MCP-compatible LLM agent for read-only, scope-aware bug bounty triage.

### Highlights

- **HTTP/HTTPS MITM Proxy** (`127.0.0.1:8080` by default, so only this machine can use it) with dynamic ECDSA leaf certificates, a bounded CA-scoped LRU cert cache, a 10 MiB per-body capture cap (larger bodies are still forwarded in full; History keeps the first 10 MiB), and clean graceful shutdown
- **Proxy pipeline**: request and response interception, Match & Replace rules, session-handling macros, Starlark extension hooks, HTTP/2 (ALPN `h2`) to clients, WebSocket capture, TLS pass-through for pinned hosts, upstream HTTP/SOCKS5 chaining, and invisible (non-proxy-aware) mode. Raw wire bytes are kept exactly as sent.
- **Burp/Caido-Style TUI Workbench** built on Bubble Tea v2 & Lip Gloss v2, with nine fixed workspaces:
  `1` Target (site map) · `2` Proxy history · `3` Repeater · `4` Intercept · `5` Issues · `6` Decoder · `7` Comparer · `8` Logger · `9` Scope
  - **Command palette** (`Ctrl+P` or `:`), **Send-To** menu (`Ctrl+S`), **`$EDITOR` handoff** (`Ctrl+E`), **Inspector** (`I`), and **pane zoom** (`z`)
  - **HTTP History** with a filter language (`host:api status:4xx method:POST body~"token" -ext:js`), live Request/Response preview (`v`), and one-key cURL copy (`y`)
  - **Multi-tab Repeater** with per-tab send history (`<` `>`), HTTP/2 toggle (`H`), timing breakdown (DNS / connect / TLS / TTFB), and every send recorded as a flow linked to its source
  - **Passive scanner** (missing security headers, cookie flags, CORS, exposed secrets, verbose errors, reflected input, sensitive data in URLs, version banners, cleartext credentials, directory listings) feeding the **Issues** workspace with triage (confirm / false positive)
  - **Decoder** (URL/HTML/Base64/hex/unicode/gzip/hashes/JWT, chained), **Comparer** (line/word/byte Myers diff), **Logger** (every request from every tool), **Sequencer** (token randomness from captured traffic: entropy and FIPS 140-2 tests)
- **Scope & Project Management**: Host/path/URL/wildcard/regex rules, named presets, session-only toggles (`s`), and vim-style project persistence (`:w`, `:e`, `:ls`, `N`, `P`)
- **Modular Recon Engine**: Concurrent provider pipeline (`subfinder`, `gau`, `waybackurls`, `whatweb`, `searchsploit`) with TTL-bounded caching and scope filtering; discovered URLs appear in the Target site map
- **Starlark extensions** (`~/.config/ouroboros/extensions/*.star`): sandboxed request/response hooks, passive checks, and palette actions with step and time limits
- **Headless mode (`ouroboros headless`)** for CI: proxy plus passive scanner with a JSON findings report and `--fail-on <severity>` exit status
- **Read-Only MCP Server (`ouroboros mcp`)**: Progressive 5-layer bug bounty triage over stdio for Claude Code, Cursor, Gemini CLI, and other MCP clients, including the scanner's findings (`list_findings`)

Ouroboros does not include an Intruder-style attack engine or active (payload-sending) scan checks; every finding comes from traffic you generated yourself.

---

## Architecture

```text
Browser / CLI tool / test suite
       │  HTTP · HTTPS (MITM, h2) · WebSocket · invisible · pass-through
       ▼
┌────────────────────────────────────────────────────────────────────┐
│ internal/proxy  capture → request hooks → intercept → upstream →   │
│                 response hooks → response intercept → record       │
│   hooks: matchreplace · ext (Starlark) · session macros            │
└──────────┬──────────────────────────────────────┬──────────────────┘
           │ events (internal/bus, non-blocking)  │ flows (UPSERT)
           ▼                                      ▼
┌──────────────────────────────┐   ┌─────────────────────────────────┐
│ internal/engine              │   │ SQLite WAL (schema v3)          │
│  audit (passive) → findings  │──►│  flows · flow_bodies (zstd)     │
│  sitemap · logger · repeater │   │  flows_fts (FTS5 trigram)       │
└──────┬───────────────┬───────┘   │  findings · ws_messages         │
       │ tui.Bridge    │           └───────────────┬─────────────────┘
       ▼               ▼                           │ query_only
┌──────────────┐ ┌──────────────────┐   ┌──────────▼───────────────┐
│ internal/tui │ │ ouroboros        │   │ ouroboros mcp (stdio)    │
│ workspaces   │ │ headless (CI)    │   │ read-only LLM triage     │
│ 1–9 · palette│ └──────────────────┘   └──────────────────────────┘
└──────────────┘
```

The proxy has no UI dependency: it publishes events on `internal/bus`, and the TUI, the headless runner and the engine's consumers subscribe. Bodies are stored zstd-compressed in `flow_bodies`, and History/Logger filters compile to SQL with FTS5 for `body~` terms. The same parsed query also matches live flows in memory.

---

### How traffic is handled

- **Requests arrive as the client sent them**: nothing is added (no `User-Agent`), and a `Host` header that differs from the URL is kept. The one change is `Accept-Encoding`, which is reduced to encodings Ouroboros can decode (gzip, deflate, zstd); Brotli is not requested.
- **Compressed bodies are decoded** for rules, extensions, the passive scanner, search and MCP tools. A response nobody changed is passed on byte for byte.
- **Live streams** (server-sent events, gRPC server streaming, NDJSON) are relayed as they arrive. Hooks see only their headers, and they are never paused. gRPC client and bidirectional streaming are not supported.
- **The upstream proxy** also applies to the Repeater and to session macros.
- **Repeater redirects** stop at the edge of the scope unless you confirmed sending out of scope.

---

## Installation

Requires **Go 1.26+**.

```sh
go install github.com/TsaH0/ouroboros/cmd/ouroboros@latest
```

Ensure `$GOBIN` (typically `$(go env GOPATH)/bin`) is in your `PATH`, then launch:

```sh
ouroboros
```

Or build from source:

```sh
git clone https://github.com/TsaH0/ouroboros.git
cd ouroboros
make build
./bin/ouroboros
```

### CLI Flags

| Flag | Default | Description |
|---|---|---|
| `--proxy-addr` | `127.0.0.1:8080` | Proxy listen address. `:8080` accepts other devices on your network (a phone, a VM) and prints a warning |
| `--db` | `~/.config/ouroboros/ouroboros.db` | SQLite database path (also `$OUROBOROS_DB`) |
| `--memory` | `false` | Use bounded in-memory store instead of SQLite |
| `--install-ca` | `false` | Print the local CA certificate PEM to stdout |
| `--install-skill` | `false` | Install the offline Advisor skill (`--skill-dir` to customize) |
| `--no-http2` | `false` | Do not offer HTTP/2 to intercepted clients |
| `--upstream-proxy` | | Chain through `http://`, `https://`, `socks5://` or `socks5h://` (credentials in the URL) |
| `--pass-through` | | Comma-separated host globs tunnelled without TLS interception (e.g. `*.apple.com`) |
| `--invisible` | `false` | Also accept non-proxy-aware clients (Host header / TLS SNI routing) |
| `--extensions` / `--no-extensions` | `~/.config/ouroboros/extensions` | Starlark extension directory / disable extensions |

Command-line proxy options override the saved ones (set in the TUI under `:options`) for that run only.

### Headless / CI

```sh
ouroboros headless --proxy-addr 127.0.0.1:8080 --duration 10m \
  --findings-json findings.json --fail-on medium
```

Run your integration tests through the proxy; the exit status is 1 when an open finding at or above `--fail-on` exists. Findings marked false positive in the TUI don't count.

---

## HTTPS Setup

Export the generated Ouroboros root CA certificate:

```sh
ouroboros --install-ca > /tmp/ouroboros-ca.pem
```

Trust `/tmp/ouroboros-ca.pem` in your OS or browser certificate store:

- **Debian / Ubuntu**:
  ```sh
  sudo cp /tmp/ouroboros-ca.pem /usr/local/share/ca-certificates/ouroboros.crt
  sudo update-ca-certificates
  ```
- **Arch Linux**:
  ```sh
  sudo cp /tmp/ouroboros-ca.pem /etc/ca-certificates/trust-source/anchors/ouroboros.crt
  sudo update-ca-trust
  ```
- **Firefox / Chromium**: Import `/tmp/ouroboros-ca.pem` under Authorities in browser certificate settings.

Point your browser or tool (`HTTPS_PROXY=http://127.0.0.1:8080`) at `127.0.0.1:8080`. Never share the private key stored at `~/.config/ouroboros/ca-key.pem`.

---

## TUI Keyboard Reference

Press `?` at any time inside Ouroboros to open the interactive cheat sheet.

### Navigation & Workspaces

| Key | Action |
|---|---|
| `1` … `9` | Target · Proxy history · Repeater · Intercept · Issues · Decoder · Comparer · Logger · Scope (focus if open) |
| `0` | Open another HTTP History pane |
| `Ctrl+P` / `:` | Command palette: workspaces, `recon`, `sequencer`, `match-replace`, `options`, `extensions`, plus `:w`, `:e`, `:ls`, `:clear`, `:wipe`, `:q` |
| `Ctrl+S` | Send selected flow to Repeater / Comparer A·B / Decoder / Sequencer / Inspector / extension action |
| `Ctrl+E` | Edit the selected request in `$EDITOR` (opens a Repeater tab); in Repeater edits the current tab; in Intercept edits the paused request or response |
| `I` / `z` | Inspector (params, cookies, JWTs, smart decoding) / Zoom focused pane |
| `T` | Toggle request interception ON/OFF (response interception: `:options`) |
| `Ctrl+h` / `j` / `k` / `l` | Move focus between split panes |
| `Ctrl+w` then `s` / `v` / `c` / `o` | Horizontal split / Vertical split / Close pane / Only focused pane |
| `N` / `P` | Create new project / Open project switcher |
| `?` | Toggle keyboard reference overlay |

### HTTP History & Inspector

| Key | Action |
|---|---|
| `j` / `k` | Navigate flows (updates live Request/Response split preview) |
| `/` | Filter: a plain word searches host, path, method and status; the query language supports `host:` `method:` `status:` (`404`, `4xx`, `>=400`, `400-599`) `path:` `ext:` `mime:` `source:` `in:scope` `tag:` and full-text `body~` `req~` `resp~` `header~`, with `-` to negate. In stored history `body~`, `req~` and `resp~` also search headers |
| `v` / `Tab` | Toggle live split preview / Switch Request & Response preview tab |
| `w` | Open the WebSocket viewer for the selected connection |
| `Enter` | Open full-screen Flow Detail (`Tab` cycles All/Req/Resp, `m` cycles Pretty/Raw/Headers/Params/Hex, `p` toggles Pretty/Raw) |
| `r` | Send selected flow to side-by-side Repeater |
| `y` | Copy selected flow as a shell-safe `curl` command |
| `s` / `f` / `p` | Toggle host scope (session) / Filter in-scope only / Switch scope preset |
| `C` / `D` | Clear display (keeps DB) / Wipe persisted history (with confirmation) |

### Intercept & Repeater

| Key | Action |
|---|---|
| `e` / `i` | Enter INSERT mode to edit request fields (`Esc` returns to NORMAL) |
| `f` / `d` | Forward or Drop an intercepted request (`F5` / `Ctrl+J` forwards from INSERT mode) |
| `Enter` / `s` / `F5` | Send request in Repeater (`F5` / `Ctrl+J` works while in INSERT mode) |
| `R` / `p` / `y` | Toggle Follow Redirects / Toggle JSON pretty-print / Copy edited request as `curl` |
| `[` / `]` / `t` / `X` | Repeater tabs: previous / next / new (clone) / close |
| `<` / `>` / `H` | Step through the tab's send history (an unsent edit is kept after the last entry) / Toggle HTTP/2. Tabs survive closing the pane |

### Tools

| Workspace | Keys |
|---|---|
| `1` Target | `Enter`/`l` expand, `h` collapse, `/` filter; discovered-but-unrequested URLs are dimmed, `⚑n` marks issues |
| `5` Issues | `s` cycle minimum severity, `c` confirm, `x` false positive, `o` reopen |
| `6` Decoder | `i` edit input, `a` add a transform, `x` remove last, `c` clear chain, `y` copy output |
| `7` Comparer | `m` lines / words / bytes, `w` swap, `j`/`k` scroll |
| `8` Logger | `/` query (same language as History, e.g. `source:repeater`) |
| WebSockets | `G` follow live frames, `x` text / hex, `a` this connection / all, `/` filter |
| `:options` | HTTP/2, response interception, passive scanner on/off and scope, TLS pass-through list, upstream proxy |
| `:match-replace` | `a` add `part \| match \| replace \| regex(y/n) \| comment`, `space` toggle, `d` delete; write `\\|` for a literal pipe |

### Extensions

```python
# ~/.config/ouroboros/extensions/tag.star
NAME = "tagger"

def on_request(req):              # dict: method, url, headers (name -> list), body
    req["headers"]["X-Bug-Bounty"] = ["my-handle"]

def passive_check(flow):          # return a list of finding dicts
    r = flow["response"]
    if r and "debug=true" in r["body"]:
        return [{"title": "Debug flag in response", "severity": "low", "evidence": "debug=true"}]
    return []

ACTIONS = {"SHA-256 of URL": lambda flow: sha256(flow["request"]["url"])}
```

Scripts have no file, network or clock access. Each call is limited to 5M steps and 2 s; a failing hook is logged and never breaks traffic. Builtins: `log`, `json`, `b64encode`, `b64decode`, `url_encode`, `url_decode`, `sha256`.

---

## MCP Server (`ouroboros mcp`)

`ouroboros mcp` exposes captured traffic and recon results over the [Model Context Protocol](https://modelcontextprotocol.io) (stdio) so LLM agents can assist with bug bounty triage without touching target networks.

```sh
# Claude Code
claude mcp add ouroboros -- ouroboros mcp
claude mcp add ouroboros -- ouroboros mcp --db ./engagement.db
```

Generic MCP client config:

```json
{
  "mcpServers": {
    "ouroboros": {
      "command": "ouroboros",
      "args": ["mcp"]
    }
  }
}
```

### Tools (Progressive Read-Only Layers)

| Layer | Tools | Purpose |
|---|---|---|
| **1 Survey** | `overview`, `list_hosts`, `list_scope` | Project snapshot, host volume/errors, and active scope rules |
| **2 Map** | `search_flows`, `list_endpoints`, `list_parameters`, `list_recon` | Attack-surface mapping, nested JSON/query/form parameter risk tagging, and stored recon runs |
| **3 Triage** | `triage_summary`, `triage`, `list_findings` | Single-pass classification across `injection`, `risky_params`, `server_errors`, `auth`, `sensitive_paths`, and `security_headers` (CORS/cookies/banners); passive-scanner findings with evidence and flow IDs (false positives hidden) |
| **4 Inspect** | `get_flow`, `get_flow_body`, `export_curl`, `compare_flows` | Paged body inspection, redacted `$OUROBOROS_*` cURL export, and structured header/body/timing diffs for IDOR & blind timing checks |
| **5 Review** | `list_analyses` | Stored AI analyses with high-impact class filtering |

**Resources & Prompts:** `ouroboros://methodology/*` (methodology, 404 fingerprinting, 7-question validation gate, exploit lookup, recon pipeline), `ouroboros://recon/*`, and guided prompts (`hunt`, `validate_finding`, `write_report`).

### Safety Guarantees

- **Strict read-only SQLite** (`query_only(1)`) — cannot modify the database
- **Zero network I/O** — never replays or sends requests to targets
- **Parameterized SQL** — every filter argument is bound
- **Credential redaction by default** — `Authorization`, `Cookie`, and API key headers are redacted (`export_curl` emits `$OUROBOROS_*` env vars). A client can ask for the real values with `include_credentials: true` only if you started the server with `ouroboros mcp --allow-credentials`
- **Bounded output** — paged results and capped body views prevent context flooding

---

## Advisor Skill (Non-MCP Agents)

For agents without MCP support, install the bundled offline skill explicitly:

```sh
ouroboros --install-skill
# Custom path:
ouroboros --install-skill --skill-dir ~/.gemini/antigravity-cli/skills/ouroboros-advisor
```

---

## Scope Safety & Privacy

- Scope rules that cannot be compiled are rejected; if a stored rule is broken, nothing is in scope until it is fixed. An intercepted request cannot be edited to point outside the scope.
- Only test systems you own or have explicit authorization to test (e.g., PortSwigger Web Security Academy labs or authorized bug bounty programs).
- All data stays local (`~/.config/ouroboros/ouroboros.db`, `~/.config/ouroboros/ca.pem`).
- Captured traffic may contain session tokens and credentials. A new database is readable only by you; protect copies of it. Wiping history also compacts the file, so deleted traffic does not linger in it.
- A damaged CA certificate or key is reported as an error and never silently replaced, because devices that trust the old one would stop working.

## Development

```sh
make help       # list all targets
make check      # what CI runs: formatting, vet, staticcheck, race tests, build
make cover      # test coverage
```

CI (`.github/workflows/ci.yml`) runs the same checks on pull requests and on pushes to `main`.

## License

See repository license and release notes.
