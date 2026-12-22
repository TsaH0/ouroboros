# Ouroboros

<div align="center">

```text
  ___    ___  ___  ___      _
 / _ \ / __\/ _ \/ __\__ _(_)__
| | | / /  | | | / /  / // / _ \
| |_|/ /___| |_|/ /___/ _  /  __/
 \___/\____/\___/\____/_//_/\___|
```

**An intercepting HTTP/HTTPS proxy for authorized security testing that runs in your terminal.**

[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](https://go.dev/)
[![Release](https://img.shields.io/github/v/release/TsaH0/ouroboros)](https://github.com/TsaH0/ouroboros/releases)
[![MCP](https://img.shields.io/badge/MCP-Read--Only%20Server-6C47FF)](https://modelcontextprotocol.io)

</div>

Ouroboros sits between your browser and the web, like Burp Suite or Caido. It records every request and response in a local SQLite file and lets you search, pause, edit and replay them, all from the keyboard. It is a single Go binary, needs no account, and works over SSH.

**Contents:** [Quick start](#quick-start) · [What it does](#what-it-does) · [HTTPS setup](#https-setup) · [Keys](#keys) · [Fuzzer](#fuzzer) · [Command line](#command-line) · [Headless and CI](#headless-and-ci) · [Extensions](#extensions) · [MCP server](#mcp-server) · [How it works](#how-it-works) · [Safety and privacy](#safety-and-privacy) · [Development](#development)

## Quick start

You need Go 1.26 or newer.

```sh
go install github.com/TsaH0/ouroboros/cmd/ouroboros@latest
ouroboros
```

If the command is not found, add `$(go env GOPATH)/bin` to your `PATH`. To build from source instead:

```sh
git clone https://github.com/TsaH0/ouroboros.git
cd ouroboros
make build
./bin/ouroboros
```

The proxy listens on `127.0.0.1:8080`, so only your own machine can use it. In a second terminal, send a request through it:

```sh
curl -x http://127.0.0.1:8080 http://example.com/
```

The request appears in the History pane. Press `Enter` to open it, `r` to send it to the Repeater, and `?` for all keys. To see inside HTTPS, [trust the Ouroboros certificate](#https-setup) first.

> [!IMPORTANT]
> Only test systems you own or have explicit permission to test. On first start **every host is in scope**, so all HTTPS traffic you send through the proxy is decrypted and stored. Add your target in the Scope workspace (`9`) and delete the default `*` rule before you browse anything private.

## What it does

**Capture and change traffic**

- Records HTTP/1.1, HTTP/2 and WebSocket traffic, including HTTPS.
- Pauses requests and responses so you can edit, forward or drop them.
- Rewrites traffic automatically with Match & Replace rules and [extensions](#extensions).
- Can chain through another HTTP or SOCKS5 proxy, leave chosen hosts encrypted, and accept clients that don't know they are using a proxy.
- Can show a client certificate to servers that ask for one, and require a password from its own clients.

**Investigate**

- **History** with a filter language: `host:api status:4xx method:POST body~"token" -ext:js`.
- **Repeater** with tabs, send history, timing (DNS, connect, TLS, first byte) and an HTTP/2 switch.
- **WebSocket** messages can be edited and sent again on a new connection.
- **Viewers** for JSON, GraphQL, server-sent events, protobuf (no schema needed) and gRPC.
- **[Fuzzer](#fuzzer)** that tries a list of payloads in one position of a request and shows which responses differ from the normal one.
- **Decoder** for chained transforms (URL, HTML, Base64, hex, gzip, hashes, JWT), **Comparer** for diffs by line, word or byte, and **Sequencer** for token randomness.
- **Target** builds a site map from your traffic, and **Logger** lists what the browser and the Repeater sent.

**Find leads**

- A **passive scanner** checks recorded traffic for missing security headers, weak cookies, permissive CORS, exposed secrets, verbose errors, reflected input, sensitive data in URLs, version banners, cleartext credentials and directory listings. It sends nothing itself.
- **Recon** runs `subfinder`, `gau`, `waybackurls`, `whatweb` and `searchsploit`, if you have them installed, and adds the URLs it finds to the site map.
- An **[MCP server](#mcp-server)** gives an AI agent read-only access to the captured traffic.

Ouroboros has no active scanner. Findings come from traffic you generated yourself. The only tool that sends many requests is the Fuzzer, and it needs a scope rule for the exact target first.

## HTTPS setup

Ouroboros opens HTTPS by signing certificates with its own certificate authority (CA), which it creates on first use. Your browser must trust that CA. Export it:

```sh
ouroboros --install-ca > /tmp/ouroboros-ca.pem
```

Then add it to a trust store:

- **Firefox and Chromium:** import the file under *Authorities* in the browser's certificate settings. On Linux both keep their own store and ignore the system one.
- **Debian and Ubuntu:**
  ```sh
  sudo cp /tmp/ouroboros-ca.pem /usr/local/share/ca-certificates/ouroboros.crt
  sudo update-ca-certificates
  ```
- **Arch Linux:**
  ```sh
  sudo cp /tmp/ouroboros-ca.pem /etc/ca-certificates/trust-source/anchors/ouroboros.crt
  sudo update-ca-trust
  ```

Finally, set `127.0.0.1:8080` as the browser's HTTP and HTTPS proxy. For command-line tools, use `HTTPS_PROXY=http://127.0.0.1:8080`.

Never share `~/.config/ouroboros/ca-key.pem`. Anyone who has it can impersonate any website to a machine that trusts the CA. Remove the CA from your trust store when you stop using Ouroboros.

Some apps accept only their own certificate (certificate pinning) and will refuse to connect. Tunnel them without decryption using `--pass-through "*.example.com"`.

## Keys

Press `?` in the app for the full list.

### Everywhere

| Key | Action |
|---|---|
| `1` … `9` | Open a workspace: Target, Proxy history, Repeater, Intercept, Issues, Decoder, Comparer, Logger, Scope |
| `0` | Open another History pane |
| `Ctrl+P` or `:` | Command palette |
| `Ctrl+S` | Send the selected flow to another tool |
| `Ctrl+E` | Edit the request, or a paused response, in `$EDITOR` |
| `I` | Inspect the selected flow: parameters, cookies, JWTs |
| `T` | Turn request interception on or off |
| `i` | Add the selected host to the scope for this session |
| `z` | Zoom the focused pane |
| `Ctrl+h` `j` `k` `l` | Move between panes |
| `Ctrl+w`, then `s` `v` `c` `o` | Split horizontally, split vertically, close, keep only this pane |
| `N` / `P` | New project / switch project |
| `Ctrl+C` | Quit |

The palette also opens tools that have no number: `report`, `fuzzer`, `recon`, `sequencer`, `websockets`, `match-replace`, `options` and `extensions`. These commands work as in Vim: `:w name` saves the scope rules as a project, `:e name` loads one, `:ls` lists them, `:clear` clears the screen, `:wipe` deletes the stored history after asking, and `:q` quits.

### History

| Key | Action |
|---|---|
| `j` / `k` | Move through the list |
| `Enter` | Open the flow. There, `Tab` switches between request and response, `m` between pretty, raw, headers, params and hex |
| `/` | Filter the list |
| `v` / `Tab` | Show or hide the preview / switch it between request and response |
| `r` | Send to the Repeater |
| `w` | Open the WebSocket messages of this connection |
| `y` | Copy as a `curl` command |
| `s` | Put the host in or out of scope for this session |
| `f` / `p` | Show only in-scope flows / choose a scope preset |
| `C` / `D` | Clear the screen / delete the stored history (asks first) |

A plain word in the filter searches host, path, method and status. For anything more precise, use fields. Separate terms with spaces, and put `-` in front of one to exclude it.

| Filter | Matches |
|---|---|
| `host:` `path:` `method:` `ext:` `mime:` `tag:` | Those parts of the flow |
| `status:404` `status:4xx` `status:>=400` `status:400-599` | Response status |
| `source:repeater` `source:fuzzer` | Which tool sent it |
| `in:scope` | In-scope flows |
| `body~` `req~` `resp~` `header~` | Text in the messages. In stored history, `body~`, `req~` and `resp~` also search headers |

### Intercept and Repeater

| Key | Action |
|---|---|
| `Enter` | Intercept queue: open the paused message. Repeater: send |
| `f` / `d` | Forward / drop the paused message |
| `e` or `i` | Start editing. `Esc` stops |
| `F5` or `Ctrl+J` | Forward or send while you are still editing |
| `R` / `H` | Repeater: follow redirects / use HTTP/2 |
| `[` `]` `t` `X` | Repeater tabs: previous, next, new, close |
| `<` / `>` | Step through what this tab has sent |
| `p` / `y` | Pretty-print JSON / copy as `curl` |

To pause responses as well, turn that on under `:options`. A message nobody decides on is dropped after five minutes.

### Other tools

| Where | Keys |
|---|---|
| Target | `Enter` or `l` expand, `h` collapse, `/` filter. Dimmed entries were discovered but never requested; `⚑n` counts issues |
| Issues | `Enter` open the flow, `/` filter by text, `host:shop` or `status:open` (`confirmed`, `fp`), `s` minimum severity, `c` confirm, `x` false positive, `o` reopen, `n` note, `e` export a [report](#reports) |
| Fuzzer | `m` mark the next value, `Enter` start, `Space` pause, `x` stop, `o` sort, `d` only different, `c` compare with the normal response, `S` save. See [Fuzzer](#fuzzer) |
| Decoder | `i` edit the input, `a` add a transform, `x` remove the last, `c` clear, `y` copy the result |
| Comparer | `m` lines, words or bytes, `w` swap sides, `j`/`k` scroll |
| Logger | `/` filter, with the same language as History |
| WebSockets | `G` follow new messages, `e` edit the message and send it on a new connection (`F5` or `Ctrl+J` sends, `Ctrl+T` switches between text and binary), `x` text, hex or protobuf, `a` this connection or all, `/` filter |
| Match & Replace | `a` add, `space` turn on or off, `d` delete. A rule is `part \| match \| replace \| regex (y/n) \| comment`; to use a literal pipe in a rule, put a backslash before it |

## Fuzzer

The Fuzzer repeats one request with a different payload each time, for example to find order numbers that belong to somebody else.

1. Put the target in scope with a rule that names it: press `i` on a flow in History, or add it in Scope (`9`). Rules such as `*` or `*.com` are not enough.
2. Select a request in History or the Repeater and press `Ctrl+S`, then `f`. The first value is already marked, as in `?id=§1§`. Press `m` for the next one, or type `§` around any text with `Ctrl+T` while editing.
3. Press `i` and enter the payloads, one per line. `Esc` ends editing. These lines stand for many:

   | Line | Payloads |
   |---|---|
   | `@range 1-500` | Numbers. `001-500` keeps the zeros, `0-500/10` counts in tens |
   | `@file ~/words.txt` | Every line of a file |
   | `@empty` | An empty value |

4. Press `Enter`, check the summary, and confirm with `y`.

Ouroboros first sends the unmodified request three times to learn what a normal response looks like and how much it varies. Each result then shows whether its status, length, or grep match differs, or whether it was much slower. A page that only repeats your payload is not reported.

| Setting | Default | Limit |
|---|---|---|
| Requests per second | 10 | 500 |
| Requests at the same time | 5 | 32 |
| Payloads | 1,000 | 100,000 |

Payloads are percent-encoded in URLs and form bodies; `e` sends them as they are. The attack pauses by itself after 20 failures in a row, continues if you close the pane (the top bar shows `FUZZ`), and ends when you quit. Session rules apply to every request, and the requests their macros send are not counted in the rate.

Results are not stored in the history. Press `S` to save one; it then appears in the Logger.

## Command line

```text
ouroboros [flags]             the terminal UI
ouroboros headless [flags]    proxy and passive scanner without a UI
ouroboros mcp [flags]         read-only MCP server
```

| Flag | Default | Meaning |
|---|---|---|
| `--proxy-addr` | `127.0.0.1:8080` | Where the proxy listens. `:8080` also accepts other devices, such as a phone, and prints a warning |
| `--db` | `~/.config/ouroboros/ouroboros.db` | Database file. `$OUROBOROS_DB` changes the default |
| `--memory` | off | Keep traffic in memory only (the newest 10,000 flows) |
| `--no-http2` | off | Do not offer HTTP/2 to clients |
| `--upstream-proxy` | none | Send everything on through an `http://`, `https://`, `socks5://` or `socks5h://` proxy |
| `--pass-through` | none | Comma-separated hosts to tunnel without decrypting, such as `*.apple.com` |
| `--invisible` | off | Also accept clients that are not configured to use a proxy, routing them by `Host` header or TLS server name. Scope and `--pass-through` apply as usual |
| `--invisible-port` | `443` | Upstream port for HTTPS clients of `--invisible` |
| `--insecure-upstream` | off | Accept any server certificate, for example on a test server with a self-signed one |
| `--client-cert` | none | Client certificate for a host, as `host=cert.pem,key.pem`. The host may be a pattern such as `*.example.com`. Repeat it for more |
| `--proxy-auth` | none | Require `user:password` from clients of the proxy. Prefer `$OUROBOROS_PROXY_AUTH`, because other users can see command lines. Not possible with `--invisible` |
| `--extensions` | `~/.config/ouroboros/extensions` | Where to load extensions from |
| `--no-extensions` | off | Load no extensions |

`--no-http2`, `--upstream-proxy` and `--pass-through` apply to one run. To keep such a setting, change it under `:options`. `--insecure-upstream`, `--client-cert` and `--proxy-auth` are never saved.

The WebSocket editor starts a fresh connection, so messages the original one sent first, such as a login, are not repeated. Binary messages are edited as hex.

Two flags do one job and exit: `--install-ca` prints the CA certificate, and `--install-skill` installs the [Advisor skill](#agents-without-mcp).

## Headless and CI

`ouroboros headless` runs the proxy and the passive scanner without the UI. Send your integration tests through it and let the exit status decide the build:

```sh
ouroboros headless --memory --duration 10m --report-out report.html --fail-on medium
```

| Flag | Meaning |
|---|---|
| `--duration` | Stop after this time. Without it, the run ends at `Ctrl+C` or `SIGTERM` |
| `--report-out` | Write a [report](#reports) at the end. Repeat it for several files |
| `--report-format` | `html`, `markdown`, `sarif` or `json`, if the file extension doesn't say |
| `--fail-on` | Exit with status 1 if there is a finding of this severity or higher: `info`, `low`, `medium`, `high` or `critical`. False positives don't count |
| `--findings-json` | Write the findings exactly as stored. **URLs in it may contain credentials** |

`--memory` starts each run empty. Without it, findings from earlier runs in the same database are reported too.

### Reports

A report is meant to be shared. Export one with `e` in the Issues workspace, which writes the issues you currently see, or with `--report-out`.

| File | For |
|---|---|
| `.html` | People. One file, no scripts, prints well |
| `.md` | Issue trackers and pull requests |
| `.sarif` | GitHub code scanning and other tools that read SARIF 2.1.0 |
| `.json` | Your own scripts |

Credentials are removed from every report: cookies, authorization values, keys, tokens, and URL parameters with telling names. This works by pattern, so read a report before you publish it. False positives are left out and counted. The Issues workspace never replaces an existing file; `--report-out` does.

To see findings in the Security tab of a GitHub repository, upload the SARIF file:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
  - name: Test through Ouroboros
    run: |
      ouroboros headless --memory --report-out ouroboros.sarif --fail-on medium & proxy=$!
      sleep 2
      tests=0
      HTTP_PROXY=http://127.0.0.1:8080 ./run-tests.sh || tests=$?
      kill $proxy
      wait $proxy    # fails the step if --fail-on found something
      exit $tests
  - uses: github/codeql-action/upload-sarif@v4
    if: always()
    with:
      sarif_file: ouroboros.sarif
      category: ouroboros
```

Findings belong to URLs, not to files, so each alert is listed under a path such as `shop.test/orders` and shows no source code. HTTPS tests also have to trust the [Ouroboros CA](#https-setup).

## Extensions

Extensions are small [Starlark](https://github.com/google/starlark-go) scripts, a dialect of Python. Put them in `~/.config/ouroboros/extensions/`:

```python
# tag.star
NAME = "tagger"

# Change a request before it is sent. req has method, url, headers and body.
def on_request(req):
    req["headers"]["X-Bug-Bounty"] = ["my-handle"]

# Look at a finished flow and return findings.
def passive_check(flow):
    r = flow["response"]
    if r and "debug=true" in r["body"]:
        return [{"title": "Debug flag in response", "severity": "low", "evidence": "debug=true"}]
    return []

# Add entries to the Send-to menu (Ctrl+S).
ACTIONS = {"SHA-256 of URL": lambda flow: sha256(flow["request"]["url"])}
```

A script can also define `on_response`. It may use `log`, `json`, `b64encode`, `b64decode`, `url_encode`, `url_decode` and `sha256`, and has no access to files, the network or the clock. Each call may take up to 2 seconds. If a script fails, the error is recorded and the traffic continues unchanged.

## MCP server

`ouroboros mcp` lets an AI agent query the captured traffic through the [Model Context Protocol](https://modelcontextprotocol.io). The agent can read and analyze; it cannot send requests or change the database.

```sh
claude mcp add ouroboros -- ouroboros mcp                       # Claude Code
claude mcp add ouroboros -- ouroboros mcp --db ./engagement.db  # another database
```

Other clients usually take a JSON configuration:

```json
{
  "mcpServers": {
    "ouroboros": { "command": "ouroboros", "args": ["mcp"] }
  }
}
```

| Step | Tools | What they answer |
|---|---|---|
| Survey | `overview`, `list_hosts`, `list_scope` | What was captured, and what is in scope? |
| Map | `search_flows`, `list_endpoints`, `list_parameters`, `list_recon` | Which endpoints and parameters exist, and which look risky? |
| Triage | `triage_summary`, `triage`, `list_findings` | Which flows deserve a closer look? |
| Inspect | `get_flow`, `get_flow_body`, `export_curl`, `compare_flows` | What exactly was sent, and how do two flows differ? |
| Review | `list_analyses` | Analyses stored by earlier versions. The current version does not create any |

The server also offers reference documents (`ouroboros://methodology/…`, `ouroboros://recon/…`) and three prompts: `hunt`, `validate_finding` and `write_report`.

Values of headers that usually carry credentials, such as `Authorization` and `Cookie`, are hidden. `export_curl` puts variables like `$OUROBOROS_COOKIE` in their place. An agent can ask for the real values only if you started the server with `--allow-credentials`. URLs and bodies are **not** redacted, so an agent can still see secrets that appear there.

### Agents without MCP

`ouroboros --install-skill` installs an older set of instructions and a query script to `~/.agents/skills/ouroboros-advisor`. Use `--skill-dir` for another location. The script needs `sqlite3`, `python3` and `zstd`, and it does not hide credentials. Prefer the MCP server.

## How it works

```text
Browser / CLI tool / test suite
       │  HTTP · HTTPS (MITM, h2) · WebSocket · invisible · pass-through
       ▼
┌────────────────────────────────────────────────────────────────────┐
│ internal/proxy  capture → request hooks → intercept → upstream →   │
│                 response hooks → response intercept → record       │
│   hooks: matchreplace · ext (Starlark) · session rules             │
└──────────┬──────────────────────────────────────┬──────────────────┘
           │ events (internal/bus, non-blocking)  │ flows (UPSERT)
           ▼                                      ▼
┌──────────────────────────────┐   ┌─────────────────────────────────┐
│ internal/engine              │   │ SQLite WAL (schema v3)          │
│  audit (passive) → findings  │──►│  flows · flow_bodies (zstd)     │
│  sitemap · logger · repeater │   │  flows_fts (FTS5 trigram)       │
│  fuzzer                      │   │                                 │
└──────┬───────────────┬───────┘   │  findings · ws_messages         │
       │ tui.Bridge    │           └───────────────┬─────────────────┘
       ▼               ▼                           │ query_only
┌──────────────┐ ┌──────────────────┐   ┌──────────▼───────────────┐
│ internal/tui │ │ ouroboros        │   │ ouroboros mcp (stdio)    │
│ workspaces   │ │ headless (CI)    │   │ read-only LLM triage     │
│ 1–9 · palette│ └──────────────────┘   └──────────────────────────┘
└──────────────┘
```

The proxy knows nothing about the UI. It publishes events, and the UI, scanner, site map and logger listen. A slow listener can miss an event, but it can never hold up your traffic.

What to expect from the proxy:

- **Requests are sent as the client wrote them.** Nothing is added. `Accept-Encoding` is limited to encodings Ouroboros can decode (gzip, deflate and zstd), and headers that belong to a single connection are removed, as HTTP requires.
- **Unchanged responses are passed on byte for byte.** Rules, extensions, the scanner and search see compressed bodies decompressed.
- **Large bodies are delivered in full.** History keeps the first 10 MiB of each and tags the flow as truncated.
- **Live streams arrive as they are sent** (server-sent events, gRPC server streaming, NDJSON). They are never paused, and rules can change only their headers. gRPC client and bidirectional streaming are not supported.
- **Every tool uses the upstream proxy and TLS settings**, including the Repeater. The external Recon programs do not.

The [study guide](docs/study/README.md) explains the design in depth, from first principles to the bugs found along the way.

## Safety and privacy

- **Scope decides what is decrypted.** HTTPS to a host that is not in scope is tunnelled unread. Plain HTTP is always recorded.
- **Tools respect the scope.** The Repeater, the WebSocket editor and Recon ask before they contact a host outside it, Repeater redirects stop at its edge, and a paused request cannot be edited to leave it.
- **The Fuzzer is stricter.** It only contacts hosts that a scope rule names, checks every request and redirect, and has no override. The default rule for every host does not count.
- **Broken rules fail closed.** Invalid rules are rejected. If a stored rule is damaged, nothing counts as in scope until you fix it.
- **Captured traffic contains secrets.** The database holds cookies, tokens and bodies unencrypted. Only your user can read a new database; look after any copies.
- **Wiping history removes it from the file**, not just from the list. Issues are kept.
- **The CA is never silently replaced.** If it is damaged, Ouroboros reports an error, because a new CA would break every client that trusts the old one.

Everything is stored in `~/.config/ouroboros/`: the database, the CA, projects, extensions and the log file `ouroboros.log`.

## Development

```sh
make help     # list all targets
make check    # everything CI runs: formatting, vet, staticcheck, race tests, build
make cover    # test coverage per package
```

[CI](.github/workflows/ci.yml) runs the same checks on pull requests and on pushes to `main`.
