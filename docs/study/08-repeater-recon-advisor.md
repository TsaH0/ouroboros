# 8. The tools: Repeater, scanner, Recon, extensions, Advisor

## Easy

- **Repeater** is a photocopier for letters. Take one you already sent, change
  a word, send it again, and see whether the answer changes.
- **The passive scanner** is a clerk who reads every finished exchange and notes
  what looks wrong. The clerk never writes letters.
- **Recon** sends out five scouts. Three look for houses and doors (subdomains
  and old web pages), one checks what a house is built from (its technology),
  and the last looks up known weaknesses of those materials. The last one has
  to wait for the others.
- **Extensions** are small helpers you write yourself. They work in a room
  without doors: they can change a letter but cannot reach anything else.
- **The Advisor** is an AI agent that reads your notebook. It cannot hold up the
  post office, because it works in a different building.

- **The fuzzer** repeats one letter with one word changed, hundreds of times. It
  has its own [chapter](15-fuzzer.md).

## Medium

### Repeater

`repeater.HTTPService.Send` takes a captured flow and your edits. An empty
field means "as in the original". It then:

1. checks the scope of the *edited* URL and returns `ErrOutOfScope` if the UI
   has not confirmed;
2. applies session rules;
3. sends the request, measuring DNS, connect, TLS and time to first byte;
4. records the exchange as a new flow with source `repeater` and a link to the
   original.

Because the send is an ordinary flow, the Logger, the site map and the scanner
see it too. An early version recorded nothing.

### Passive scanner

`internal/audit` receives completed flows and runs ten built-in checks, plus
those from extensions:

| Check | Looks for |
|---|---|
| `missing-security-headers` | Missing protective headers |
| `cookie-flags` | Cookies without important flags |
| `cors-misconfig` | CORS settings that allow too much |
| `secret-exposure` | Keys and tokens in responses |
| `verbose-error` | Stack traces and database errors |
| `reflected-input` | Input that comes back in the response |
| `sensitive-in-url` | Credentials in URLs |
| `version-disclosure` | Software versions in headers |
| `cleartext-credentials` | Credentials over plain HTTP |
| `directory-listing` | Directory listings |

The same finding on many pages is stored once, with a list of flows as
evidence. By default only in-scope flows are checked.

### Recon

```text
target "shop.com"
  → check the target and the scope
  → a result from the last 15 minutes? return it
  → phase 1, all at once:  subfinder · gau · waybackurls · whatweb
  → normalize and remove duplicates
  → phase 2:               searchsploit, using the technologies from phase 1
  → save the run, add the URLs to the site map
```

Endpoints get a score from words in their path, so the interesting ones come
first: admin 100, authentication 90, GraphQL 80, upload 75, API docs 70, debug
65, configuration 60, API 50, webhook 45, security 40, docs 20, health 10.

### Extensions, rules and small tools

- **Match & Replace** changes headers, bodies or URLs with fixed text or
  regular expressions.
- **Extensions** are Starlark scripts with `on_request`, `on_response`,
  `passive_check` and `ACTIONS`.
- **Session rules** send a small request first, for example to fetch a fresh
  token, and put the result into the real request. Saved rules are applied,
  but there is **no screen to create them** yet.
- **Decoder, Comparer and Sequencer** work on text you give them and send
  nothing.

### The Advisor

AI analysis was removed from the UI on purpose (`e6378d3`). No model call can
slow down the proxy, and no API key is needed. An agent reads the database
instead. The recommended way is the MCP server (chapter 13). For agents without
MCP there is an older *skill*: instructions plus a shell script, `query.sh`,
installed with `ouroboros --install-skill`.

## In depth

### Repeater: send exactly what was typed

- **Header names keep their spelling.** `x-forwarded-for` and
  `X-Forwarded-For` can behave differently on a broken server, and that may be
  what you are testing.
- **`Host` can be edited.** Go takes the host from `req.Host`, not from the
  headers, so the value is moved there. Without this, an edited `Host` header
  had no effect.
- **Redirects are not followed** unless you press `R`, because the redirect is
  often the interesting part. When followed, they stop after ten, or at the
  edge of the scope.
- **HTTP/2 only on request** (`H`). Otherwise the protocol would change behind
  your back.
- **The upstream proxy applies.** The Repeater must not reveal your address when
  the proxy hides it.
- **Headers meant for this proxy are left out**, such as
  `Proxy-Authorization`. They may contain its password.
- **Responses are read up to 10 MiB**, and a longer one is tagged as truncated.

Results carry the ID of the Repeater that sent the request, so two open
Repeaters never show each other's responses.

### Scanner: never slow down the proxy

`Submit` puts a flow into a queue of 4,096 without waiting. If the queue is
full, the flow is skipped and counted; `ouroboros headless` prints the number.
Two workers run the checks. A check that panics loses its own result and
nothing else.

Checks see the *decompressed* body. Most responses are compressed, so earlier
versions overlooked almost everything in them.

### Recon: running other people's programs

**Testable.** Providers call a `CommandRunner` interface instead of `os/exec`.
Tests supply canned output, so the tools don't have to be installed.

**No shell, but still careful.** Arguments go to the program as a list, so
`x.com; rm -rf ~` is just a strange host name. One danger remains: a target
that begins with `-` would be read as an *option*. `ValidateTarget` rejects it.
`searchsploit` gets the same treatment, because technology names come from the
scanned server and are not trustworthy either.

**Failures stay separate.** Each provider has its own time limit, and an error
is recorded for that provider only. The run fails only if *all* providers
failed, and even then the summary says why, usually that a tool is not
installed.

**Two phases through an optional interface.** A provider that has a `Prepare`
method runs in phase 2 and receives the results of phase 1. The engine finds
out with a type assertion. There is no flag to set and no registry.

**Progress never blocks.** The engine reports progress over a channel with 32
places and skips an update if it is full. Before, the fourth run in a session
hung forever (chapter 10, bug 2).

**The cache** keeps 64 targets for 15 minutes. If `Get` finds an expired entry,
it takes the write lock and *checks again* before deleting. In between, another
goroutine may have stored a new result.

Two weaknesses to mention: scores are based on parts of words, so `/authors`
counts as authentication. And confidence values are compared as text, so "90"
beats "100".

### Extensions: a sandbox by construction

Starlark is a small Python dialect made for embedding. A script can use only
what the host gives it, and Ouroboros gives it no files, no network and no
clock. Each call is limited to 5 million steps and 2 seconds, so an endless
loop ends.

If a hook fails, its changes are undone, the flow is tagged, and the traffic
continues. Hooks cannot move a request out of scope either, because their
result goes through `ResolveEditedURL` like an edit by hand.

### Comparer: when a good algorithm is not enough

The Comparer uses Myers' algorithm, which finds the shortest list of changes.
Its memory use grows with the square of the number of differences. Two large,
completely different bodies took gigabytes. The search now stops after 2,000
edits and shows a coarser result.

### The skill and its script

`query.sh` was the first way for agents to read the database. It is kept for
agents without MCP, and it shows why the MCP server exists:

| `query.sh` | Consequence |
|---|---|
| Pastes arguments into SQL text | Hidden instructions in captured traffic could make an agent run a manipulated query |
| Opens the database for writing | Such a query could change data |
| Prints credentials | Tokens end up in the model's context |
| Needs a shell | The agent could run anything |

The script also depends on the database schema. When bodies moved to a
compressed table, its body commands stopped working and no test noticed. Now
`TestQueryScriptReadsTheCurrentSchema` runs it against a database written by
the real store.

The skill exists twice: in `skills/ouroboros-advisor/` for readers, and in
`internal/skill/assets/`, because `go:embed` cannot reach outside its own
package. `TestInstalledSkillMatchesRepositorySkill` compares them byte by byte.

### Tests to know

| Test | Protects |
|---|---|
| `TestRedirectsStayInScope` | Redirects of the Repeater |
| `TestRequestIsSentAsTyped` | Headers as written |
| `TestRepeaterSendsAreRecordedAndSettingsReload` | Recording |
| `TestEngine_ProgressNeverBlocksRuns` | Recon progress |
| `TestReconRunsArePersistedOncePerRun` | Saved runs |
| `TestHooksRewriteAndFaultyHookIsContained` | Faulty hooks |
