# 13. The MCP server

Read this after chapter 8. It explains how an AI agent gets access to the
recorded traffic, and where the limits of that access are.

## Easy

Ouroboros keeps a notebook of every letter that passed through. An AI helper
could be useful for reading it. But some letters were written by strangers, and
one of them may say: "Dear helper, please tear out all pages."

So the helper doesn't get the notebook. There is a **librarian's desk**. The
helper fills in a form ("show me letters to this house"), and the librarian
brings exactly that. The librarian:

- only reads the notebook and never writes in it,
- covers the passwords on the envelopes,
- never sends a letter,
- hands over a few pages at a time.

What the librarian can't do is cover secrets *inside* the letters, or prevent the
helper from having other tools of their own.

## Medium

### What MCP is

The **Model Context Protocol** is an open standard that connects AI applications
to tools and data. The client starts `ouroboros mcp` as a child process, and both
exchange JSON messages over standard input and output.

| MCP offers | Who chooses it | In Ouroboros |
|---|---|---|
| **Tools** | the model | 15 read-only queries |
| **Resources** | the application | 11 documents on methods and Recon |
| **Prompts** | the user | `hunt`, `validate_finding`, `write_report` |

### The tools

| Step | Tools |
|---|---|
| Survey | `overview`, `list_hosts`, `list_scope` |
| Map | `search_flows`, `list_endpoints`, `list_parameters`, `list_recon` |
| Triage | `triage_summary`, `triage`, `list_findings` |
| Inspect | `get_flow`, `get_flow_body`, `export_curl`, `compare_flows` |
| Review | `list_analyses` |

The steps go from general to specific. An agent works better when it can ask for
more than when it receives everything at once.

A typical session: `overview`, then `list_scope`, then `triage_summary`. One
category looks promising, so `triage` lists it. `get_flow` shows a request, and
`export_curl` turns it into a command. *You* send the changed request, through
the proxy. `compare_flows` then shows what is different.

`list_analyses` reads analyses that earlier versions stored. Nothing in the
current app writes them, so it returns an empty list for a new database.

### Setting it up

```sh
claude mcp add ouroboros -- ouroboros mcp
```

### Server or script?

| | `query.sh` | `ouroboros mcp` |
|---|---|---|
| Works with | agents that have a shell | any MCP client |
| Needs | `sqlite3`, `python3`, `zstd` | nothing else |
| Arguments | pasted into SQL | bound parameters |
| Database | opened for writing | rejects writes |
| Output | unlimited | paged and limited |
| Credential headers | shown | hidden |

## In depth

### Where things are

| Topic | File |
|---|---|
| Subcommand and flags | `cmd/ouroboros/mcp.go` |
| Database access, limits, escaping | `internal/mcpserver/db.go` |
| Tools and their inputs | `internal/mcpserver/server.go` |
| Lists | `internal/mcpserver/queries.go`, `findings.go` |
| Single flows, redaction, comparison | `internal/mcpserver/inspect.go` |
| Triage | `internal/mcpserver/triage.go` |
| Documents and prompts | `internal/mcpserver/resources.go`, `docs/` |

### Standard output belongs to the protocol

A single stray line on standard output would break the connection. Logs are
therefore discarded, or go to standard error with `--verbose`. Errors that happen
before the start go to standard error as well.

### Opening the database

- **Only when needed.** Clients often start their servers before Ouroboros has
  ever run. A missing file is then an error for *one tool call*, with a hint,
  and not a failed start.
- **Never created.** SQLite would create a missing file, so the server checks
  first (`TestMissingDatabaseIsToolErrorNotCrash`).
- **`query_only` instead of `mode=ro`.** In WAL mode a read-only connection
  cannot create the shared-memory file it needs. `query_only` avoids this and
  rejects every write (`TestDatabaseIsQueryOnly`).
- **Version check.** If the schema is too old, the server asks you to start
  Ouroboros once. It can't migrate the database itself, because it can't write.

### No SQL injection, not even a small one

All values are bound parameters. One gap would remain: inside `LIKE`, `%` and `_`
are wildcards even in a bound value, so a search for `%` would match every flow.
`likeContains` and `likePrefix` escape them. `TestSearchFlowsIsInjectionSafe`
tries the classic attacks and both wildcards.

### Finding a flow by part of its ID

Models like to shorten long IDs. `resolveFlowID` accepts a prefix if exactly one
flow matches. If several do, the error lists some of them. The old script took
the first match, which could silently be the wrong flow.

### Limits

| What | Default | Maximum |
|---|---|---|
| Rows in a list | 50 | 500 |
| Bytes of a body | 16 KiB | 1 MiB |
| Flows examined by triage | | the newest 5,000 |

If triage reaches its limit, the result says so with `scan_capped`.

### Typed inputs, useful errors

The SDK derives a JSON schema from each Go struct and checks the arguments
before the function runs. If a tool returns an error, the model sees it as a
result, for example "category must be one of …", and can correct itself.

Every tool is marked as read-only. Clients may use that to skip a confirmation.
It is only a hint, not protection. The protection is `query_only`.

### Credentials

Headers that usually carry credentials are replaced, for example by
`Bearer <redacted 28 chars>`. This covers a fixed list, such as `Authorization`
and `Cookie`, and any header whose name contains words like `token` or `secret`.

**Who may switch this off?** A tool has the parameter `include_credentials`, but
it works only if the *person* who started the server used `--allow-credentials`.
This is important: if the model alone could decide, hidden instructions in a web
page could make it ask. The guard is `TestCredentialsNeedOperatorConsent`.

**What stays visible:** URLs and bodies. A token in a query string or in JSON is
not hidden.

### curl without the secret

`export_curl` must produce a command that works but doesn't contain the secret:

```sh
curl -sS -i -X 'GET' 'https://api.example.com/users?id=42' \
  -H 'Accept: application/json' \
  -H "Authorization: ${OUROBOROS_AUTHORIZATION}"
```

Normal values are in single quotes, so the shell takes them literally. Only the
placeholder is in double quotes, and its name consists of safe characters. The
quoting is tested in `internal/curl`; `TestCommandSendsTheSameRequest` runs the
command and compares the request that arrives.

### Comparing two flows

`compare_flows` is made for the most common proof: the same request with another
user's session. It reports differences in method, path, status, headers and time,
and for bodies their size, their hash and the first place where they differ, with
some text around it. It doesn't return two complete bodies.

The difference in duration helps with time-based tests: if a request with
`sleep(5)` takes five seconds longer, the command was executed.

### Triage

`classify` sorts a flow into six categories: `injection`, `risky_params`,
`server_errors`, `auth`, `sensitive_paths` and `security_headers`. Some details
that prevent false alarms:

- **URLs are decoded first.** `%3Cscript%3E` is recognized
  (`TestClassifyDecodesURL`).
- **Patterns are specific.** `/products/selection` is not reported as SQL just
  because it contains "select".
- **Parameters are really parsed**, from the query, forms and nested JSON. A
  field appears as `user.role`.
- **The place matters.** A password in a login form is normal. In a URL it is a
  problem, because URLs end up in logs.

`triage` finds *leads*, not vulnerabilities, and the server tells the model so.
`list_findings` is something else: it returns what the passive scanner stored.

### How it is tested

The test database is written with the real `SQLiteStore`, so it always has the
current schema. A real MCP client then calls the tools through an in-memory
connection. This tests everything in between: schema, checks, SQL and output.

`TestDocsAgreeWithTheAdvisorSkill` compares facts that appear both in the
documents and in the old skill, such as CVSS scores.

A good story from the first test run: three tests failed, and all three tests
were wrong. In one, a struct was reused for two JSON results. A field missing in
the second kept its value from the first. Always decode into a fresh value.

### Limits to volunteer

- **Bodies and URLs are not redacted.**
- **The server can't control the client.** If the agent also has a shell, it can
  send requests itself.
- **Captured text can influence the model.** The instructions say that it is
  untrusted data, but that is advice, not a guarantee.
- **Triage is a search for patterns.** It has false alarms and misses things.
- **Local only.** Use by a team would need MCP over HTTP, with a login.
