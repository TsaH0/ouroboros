# 8. Repeater, Recon and the Advisor skill

> **Update (2026-12-02):** the Advisor is now also, and preferably, an
> **MCP server** (`ouroboros mcp`). It fixes the script's security issues
> described below. See [chapter 13](13-mcp-server.md). This chapter keeps
> the skill because it explains where the design came from.

## ELI10

- **Repeater** is a photocopier for letters: take a letter you already
  sent, change one word, send it again, and see if the answer changes.
  That is how you find out what a website does with strange input.
- **Recon** sends five scouts with different talents. Three look for
  houses and doors on the street (other subdomains and old web pages), one
  peeks at what each house is built from (the technology), and the last
  one checks a big book of known weaknesses for those building materials.
  The scouts work at the same time; the last one waits for the others.
- **The Advisor** is a separate helper (an AI agent) who reads your
  notebook (the database) through a small window. It can read, but the
  window has no door: it cannot slow down or break the proxy.

## ELI-Fresher

### Repeater

`repeater.HTTPService` replays a captured flow with optional edits:

```go
type Edits struct { Method, URL string; Headers map[string][]string; Body []byte }

func (s *HTTPService) Replay(ctx, flow, edits) (*model.Message, error) {
    if s.scope != nil {
        target := edits.URL or flow.Request.URL
        if s.scope.Status(parse(target)) != in_scope { return nil, ErrOutOfScope }
    }
    return s.replay(ctx, flow, edits)   // http.Client, 30 s timeout
}
```

Empty edit fields fall back to the original request. The UI builds the
edits from four inputs (method, URL, a headers textarea parsed as
`Name: value` lines, and the body) and sends them as a Cmd so the network
call runs off the UI goroutine.

Repeater uses its own `http.Client`, **not** the proxy, so replays are
not recorded in History. (Burp records them in its own tab; adding a
`SaveFlow` here would give you a replay log.)

### Recon: the pipeline

```text
target "shop.com"
   │  scope check (prompt if not in scope)
   ▼
Engine.Run ──► cache hit? → return it
   │
   ├─ phase 1, concurrently, each with its own timeout:
   │     subfinder -d shop.com -silent        → hosts
   │     gau shop.com                         → URLs (from archives)
   │     waybackurls shop.com                 → URLs (Wayback Machine)
   │     whatweb --no-errors --color=never http://shop.com → technologies
   │
   ├─ normalise phase-1 findings → summary₁
   │
   ├─ phase 2: providers that implement SummaryAwareProvider
   │     searchsploit.Prepare(summary₁)  (gets the technologies)
   │     searchsploit --json "<tech> <version>"   for each → exploits
   │
   └─ normalise everything → ReconSummary {Hosts, Endpoints, Technologies,
                                           Vulnerabilities, Providers}
```

Endpoints are **classified and scored** by path keywords
(`normalize.go` `ClassifyEndpoint`): Admin 100, Auth 90, GraphQL 80,
Upload 75, Swagger 70, Debug 65, Config 60, API 50, Webhook 45, Security
40, Docs 20, Health 10, other 0. The Endpoints tab is sorted by score, so
`/admin` and `/login` float to the top.

### The Advisor skill

AI analysis was taken **out of the TUI** on purpose (`e6378d3`, see
`internal/tui/llm.go`): no model call ever blocks the UI or the proxy, and
no API key is needed to run Ouroboros. Instead:

- `ouroboros --install-skill` writes an agent skill (Markdown instructions
  + a shell script + six methodology references) to
  `~/.agents/skills/ouroboros-advisor/`. The files are embedded in the
  binary with `//go:embed`, so `go install` alone delivers them.
- Installing is **explicit**: the binary never writes into your home
  directory just because it started (README: "Go installs binaries, not
  agent skills").
- An agent (Claude Code, Gemini CLI, ...) then runs `query.sh <command>`,
  which queries the SQLite database with the `sqlite3` CLI.

`query.sh` is organised in **layers** so an agent starts broad and drills
down, keeping its context small:

| Layer | Commands |
|---|---|
| 1. Overview | `overview`, `presets`, `hosts`, `flows` |
| 2. Filter | `filter --host/--method/--status/--search`, `endpoints`, `params` |
| 3. Triage | `triage` (counts), `triage-injections`, `triage-params`, `triage-errors`, `triage-auth`, `suspicious` |
| 4. Inspect | `flow <id>`, `body <id> req|resp`, `headers`, `curl <id>`, `diff <id1> <id2>` |
| 5. Results | `analyses`, `analysis <id>`, `scope` |

`SKILL.md` adds methodology layers (bug-bounty thinking, 404-page stack
fingerprinting, a validation gate before reporting) and points to
`references/*.md` for active recon tools.

## ELI-Professional

### Recon engine design points

**Testability through `CommandRunner`.** Providers never call `os/exec`
directly; they call `Runner.Run(ctx, name, args)`. Tests inject fake
runners that return canned output, so the provider parsers and the engine
are tested without the tools installed (`recon_test.go`,
`searchsploit_test.go`). `DefaultCommandRunner` uses
`exec.CommandContext`, so a timeout or cancellation kills the process.

**No shell, but still argument injection.** Arguments are passed as an
argv slice, never through `sh -c`, so a target like `x.com; rm -rf ~` is
just a strange domain. However, a target beginning with `-` is parsed by
the tool as an **option** (`gau --o /tmp/x`-style argument injection).
The defence is a `--` separator before positional arguments (where the
tool supports it) or validating the target as a hostname first.

**Concurrency and partial failure.** Each provider runs in its own
goroutine with `context.WithTimeout`; results are appended under one
`sync.Mutex`. A failing provider records `status=error` and its message
but does not fail the run. The run fails only if **every** provider failed
(`TestEngine_AllProvidersFailReturnsDiagnostics`), and even then returns
the summary with provider statuses, so the UI can show *why* (usually
"`subfinder` not found in PATH"; `ab0e807`).

**Two phases via an optional interface.** `SummaryAwareProvider` adds
`Prepare(*ReconSummary)`. The engine type-asserts each provider; those
that implement it run in phase 2 with the phase-1 summary. This is the
Go idiom for an optional capability: no flags, no registry, no base class
(`TestEngine_DefersSummaryAwareProviders`). Note the `Role` field
(`discovery`/`enrichment`) is metadata only; `whatweb` is "enrichment" but
runs in phase 1 because it does not need the summary.

**Normalisation and dedupe** (`normalize.go`):

- `NormalizeURL`: add `http://` if missing, lower-case scheme and host,
  drop default ports (`:80` for http, `:443` for https), drop the
  fragment, drop a trailing `/` (except root), and **sort query
  parameters** (and values) so `?b=2&a=1` and `?a=1&b=2` dedupe.
- `DeduplicateHosts/Endpoints/Technologies/Vulns`: merge by key with a
  map, union the `Sources` sets, keep the highest score, then sort for
  deterministic output (map iteration order is random in Go, so sorting
  is what makes the UI and the tests stable).

Known weaknesses of the heuristics (good to volunteer):

- `ClassifyEndpoint` uses `strings.Contains`, so `/administrator-bio` is
  "Admin" and `/authors` is "Auth". Matching path **segments** would be
  more precise.
- Technologies dedupe keeps "higher" confidence by **string** comparison
  (`"90" > "100"` is true lexically).
- `searchsploit` searches `"<name> <version>"` per technology, so a tech
  with a long version string often returns nothing; and it searches every
  technology, including noise like `HTTPServer`.

**Cache.** `recon.Cache` keys by target string for the whole session.
A second run for the same target returns instantly
(`TestEngine_CacheHitSkipsProviders`). There is no expiry and no way to
force a re-run except restarting.

**The progress channel and its history.** The engine reports provider
progress on a buffered channel (capacity 32); the UI reads it with a Cmd
that blocks on the channel and returns one update as a Msg. Two real bugs
came from this design:

1. The first version **closed** the channel when a run finished, so the
   second run panicked with *send on closed channel*. Fixed in `f6af54e`
   (`TestEngine_CanRunDifferentTargetsSequentially`).
2. The UI must **re-subscribe after every update** (return the same
   "wait for next" Cmd again). The original handler did; the workspace
   refactor dropped it, so only the first update was ever read, the
   buffer filled, and the **fourth** recon run in a session hung forever.
   Fixed on 2026-12-02 in two layers: the UI re-arms the listener, and
   the engine's `emit` never blocks (chapter 10, bug 2).

A more robust design: pass a per-run progress channel (or a callback) into
`Run`, close it when the run ends, and have the UI loop until closed. That
removes shared state between runs entirely.

**Cancellation leak.** `runProviders` returns as soon as `ctx` is done,
but the provider goroutines are still running. Since progress sends are
now non-blocking they finish on their own once their per-provider
timeouts expire; they are abandoned rather than joined.

### Repeater design points

- **Scope check before the request**, using the edited URL if present, so
  you cannot sneak a request to an out-of-scope host by editing the URL.
- **Out of scope:** `Replay` refuses with `ErrOutOfScope`, the Repeater
  asks "send anyway? y/n", and `y` sends a message with `override: true`
  that the app routes to `ReplayOverride`. Until chapter 10's bug 1 fix,
  nothing called `ReplayOverride` and the prompt never appeared.
- **Results are addressed.** Each send carries the sending view's ID
  (`origin`), stamped by the `repeaterView` adapter; results come back
  with the same origin and every other Repeater ignores them.
- Headers are set with `req.Header[k] = vals`, keeping your exact
  capitalisation (no canonicalisation), which matters when testing
  servers that treat `X-Forwarded-For` and `x-forwarded-for` differently.
  `Host` is the exception: Go's client takes it from the URL (or
  `req.Host`), not from the header map, so editing a `Host:` line does
  nothing. Host-header attacks therefore need the URL changed instead.
- The `http.Client` follows redirects by default (up to 10). A security
  tester usually wants to see the 302 itself; `CheckRedirect` returning
  `http.ErrUseLastResponse` would show it.

### Advisor design points

- **Separation of concerns:** the TUI writes; the agent reads. The only
  shared contract is the database schema. WAL mode makes concurrent
  reading safe (chapter 6).
- **Progressive disclosure:** counts first (`triage`), then JSON lists
  (`triage-injections`, `LIMIT 100`), then one flow. Agents work best
  when they can ask for more instead of receiving everything.
- **`curl` generation** (`query.sh curl <id>`) turns a captured flow into a
  reproducible command, so every AI hypothesis becomes an experiment you
  can run (the SKILL.md rule: "every AI suggestion must become a `curl`
  experiment").
- **Security of the script itself.** Flow IDs and filters are pasted into
  SQL strings (`WHERE id LIKE '%${id}%'`), not bound as parameters. The
  database content is attacker-controlled (it is captured web traffic),
  and an AI agent reads it; a prompt injection in a page could steer the
  agent into running `query.sh flow "x' ... ; ATTACH DATABASE ..."`-style
  input. Hardening: `sqlite3 -readonly`, validate IDs against
  `^[0-9A-Z]+$`, and use `.parameter set` bindings. This is a good answer
  to "what is the threat model of giving an LLM access to captured
  traffic?" The MCP server (chapter 13) is the actual fix: bound
  parameters with escaped `LIKE` patterns, a `query_only` connection,
  credential redaction and bounded output. `query.sh` itself is
  unchanged.
- **Two copies, one test.** The skill exists in `skills/ouroboros-advisor/`
  (for reading in the repo) and in `internal/skill/assets/` (for
  `//go:embed`, which cannot reach outside its package directory). They
  once drifted: the embedded `query.sh` was flat, so `--install-skill`
  produced a skill whose instructions pointed at a missing
  `scripts/query.sh` (chapter 10, bug 5). The fix moved the file, and
  `TestInstalledSkillMatchesRepositorySkill` now compares every installed
  file, path and byte with the repo copy.
- `SKILL.md` also hard-codes one absolute path from the author's machine
  (`/home/Tejesh/Projects/ouroboros/...`) as an example; harmless but
  worth removing before others use it.

### The unused `internal/llm` package

`internal/llm` contains provider clients (OpenAI-compatible including
NVIDIA NIM, Ollama, Gemini), structured-output JSON schemas, and an
`Analyzer` that produces per-flow, bulk and recon findings, with 13 tests.
Nothing imports it any more: the UI integration was removed when AI moved
to the skill. Either delete it or expose it through a CLI subcommand
(`ouroboros analyze <flow-id>`) that writes to the `analyses` table, which
`query.sh analyses` and the MCP tool `list_analyses` already read.
