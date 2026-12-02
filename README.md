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

- **HTTP/HTTPS MITM Proxy** (`127.0.0.1:8080`) with dynamic ECDSA leaf certificates, a bounded CA-scoped LRU cert cache, 10 MiB body capture caps, and clean graceful shutdown
- **Burp/Caido-Style TUI Workbench** built on Bubble Tea v2 & Lip Gloss v2:
  - Persistent top navigation bar (`[0] History`, `[3] Intercept`, `[4] Scope`, `[5] Recon`) with live intercept badge and proxy address
  - **HTTP History** with real-time search (`/`), live side-by-side Request/Response split preview (`v`), response size & timing columns, and one-key cURL copy (`y`)
  - **Flow Detail Inspector** with All/Request/Response tabs, syntax-highlighted headers, automatic gzip decompression, pretty/raw JSON toggle (`p`), and safe hex previews for binary payloads
  - **Intercept Queue (`3`)** with floating request editor (`e`), forward (`f`), drop (`d`), and in-insert forward (`F5` / `Ctrl+J`)
  - **Side-by-Side Repeater (`r`)** with Request/Response split layout, latency & size badges, `Host` header override support, opt-in Follow Redirects (`R`), and scope enforcement
  - **Interactive Keyboard Reference (`?`)** and action toast notifications
- **Scope & Project Management**: Host/path/URL/wildcard/regex rules, named presets, session-only toggles (`s`), and vim-style project persistence (`:w`, `:e`, `:ls`, `N`, `P`)
- **Modular Recon Engine**: Concurrent provider pipeline (`subfinder`, `gau`, `waybackurls`, `whatweb`, `searchsploit`) with TTL-bounded caching and scope filtering
- **Read-Only MCP Server (`ouroboros mcp`)**: Progressive 5-layer bug bounty triage over stdio for Claude Code, Cursor, Gemini CLI, and other MCP clients

---

## Architecture

```text
Browser / CLI Tool
       │  HTTP / HTTPS (CONNECT + dynamic ECDSA MITM)
       ▼
┌──────────────────────────────────────────────────────────┐
│  internal/proxy   (bounded body reads, LRU cert cache)   │
└──────────┬─────────────────────────────────┬─────────────┘
           │ live events                     │ WAL writes
           ▼                                 ▼
┌─────────────────────────┐     ┌──────────────────────────┐
│  internal/tui           │     │  SQLite WAL              │
│  History · Intercept    │◄───►│  ~/.config/ouroboros/    │
│  Repeater · Scope ·     │     │    ouroboros.db          │
│  Recon · Help (?)       │     └────────────┬─────────────┘
└─────────────────────────┘                  │ query_only
                                             ▼
                                ┌──────────────────────────┐
                                │  ouroboros mcp (stdio)   │
                                │  Read-only LLM triage    │
                                └──────────────────────────┘
```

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
| `--proxy-addr` | `:8080` | Proxy listen address |
| `--db` | `~/.config/ouroboros/ouroboros.db` | SQLite database path (also `$OUROBOROS_DB`) |
| `--memory` | `false` | Use bounded in-memory store instead of SQLite |
| `--install-ca` | `false` | Print the local CA certificate PEM to stdout |
| `--install-skill` | `false` | Install the offline Advisor skill (`--skill-dir` to customize) |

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
| `0` / `3` / `4` / `5` | Open or focus HTTP History / Intercept Queue / Scope / Recon |
| `Ctrl+h` / `j` / `k` / `l` | Move focus between split panes |
| `Ctrl+w` then `s` / `v` / `c` / `o` | Horizontal split / Vertical split / Close pane / Only focused pane |
| `I` | Toggle global request interception ON/OFF |
| `:` | Open vim-style command bar (`:w`, `:e`, `:ls`, `:clear`, `:wipe`, `:q`) |
| `N` / `P` | Create new project / Open project switcher |
| `?` | Toggle keyboard reference overlay |

### HTTP History & Inspector

| Key | Action |
|---|---|
| `j` / `k` | Navigate flows (updates live Request/Response split preview) |
| `/` | Live search filter across host, path, method, and status code (`Esc` clears) |
| `v` / `Tab` | Toggle live split preview / Switch Request & Response preview tab |
| `Enter` | Open full-screen Flow Detail (`Tab` cycles All/Req/Resp, `p` toggles JSON pretty-print) |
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
| **3 Triage** | `triage_summary`, `triage` | Single-pass classification across `injection`, `risky_params`, `server_errors`, `auth`, `sensitive_paths`, and `security_headers` (CORS/cookies/banners) |
| **4 Inspect** | `get_flow`, `get_flow_body`, `export_curl`, `compare_flows` | Paged body inspection, redacted `$OUROBOROS_*` cURL export, and structured header/body/timing diffs for IDOR & blind timing checks |
| **5 Review** | `list_analyses` | Stored AI analyses with high-impact class filtering |

**Resources & Prompts:** `ouroboros://methodology/*` (methodology, 404 fingerprinting, 7-question validation gate, exploit lookup, recon pipeline), `ouroboros://recon/*`, and guided prompts (`hunt`, `validate_finding`, `write_report`).

### Safety Guarantees

- **Strict read-only SQLite** (`query_only(1)`) — cannot modify the database
- **Zero network I/O** — never replays or sends requests to targets
- **Parameterized SQL** — every filter argument is bound
- **Credential redaction by default** — `Authorization`, `Cookie`, and API key headers are redacted (`export_curl` emits `$OUROBOROS_*` env vars unless `include_credentials: true`)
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

- Only test systems you own or have explicit authorization to test (e.g., PortSwigger Web Security Academy labs or authorized bug bounty programs).
- All data stays local (`~/.config/ouroboros/ouroboros.db`, `~/.config/ouroboros/ca.pem`).
- Captured traffic may contain session tokens and credentials; protect your SQLite database accordingly.

## Development

```sh
make fmt
go vet ./...
make test-race
make build
```

## License

See repository license and release notes.
