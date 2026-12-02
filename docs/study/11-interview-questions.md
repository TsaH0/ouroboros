# 11. Interview questions, with answers

How to use this: cover the answer, say yours out loud, then compare.
Each answer gives the **short** version (what to say first) and the
**deep** version (when they ask "why?" or "how exactly?").

---

## A. About the project

**Q1. Tell me about Ouroboros in 30 seconds.**
Short: A terminal-first intercepting proxy for web security testing,
written in Go. It captures HTTP and HTTPS through its own certificate
authority, lets you pause and edit live requests, replay them, and keeps a
scope of authorised targets enforced at the points that matter. Traffic is
stored locally in SQLite, and any LLM agent can triage it through a
built-in MCP server that reads the database, so nothing in the UI waits
on a model.
Deep: Bubble Tea UI with a tiling pane manager, a copy-on-write scope
matcher shared lock-free with the proxy, a recon pipeline over five
external tools with partial-failure reporting.

**Q2. Why build this when Burp and Caido exist?**
To learn the protocols end to end (proxying, CONNECT, TLS, certificates)
by building them; to have a keyboard-only tool that runs over SSH; and to
explore a different AI integration: an agent reading a local database
through read-only MCP tools instead of AI buttons in the UI.

**Q3. What are you proudest of?**
Pick one and tell it as a story: scope deciding what gets decrypted
(security by default in the hot path); the copy-on-write matcher; or
finding and proving the two regressions from the workspace refactor
(chapter 10) and what they taught me about test coverage.

**Q4. What would you do differently?**
Write the message-delivery tests before the big UI refactor (two
regressions slipped through), stream bodies instead of buffering,
make every shared config an atomic pointer from day one, and keep one
source of truth for the skill files.

---

## B. HTTP and proxying

**Q5. How does a browser use an HTTP proxy?**
Short: for plain HTTP it sends the absolute URL in the request line
(`GET http://host/path`); for HTTPS it sends `CONNECT host:443` and then
tunnels TLS through the proxy.
Deep: the proxy builds a fresh upstream request, strips hop-by-hop
headers (`Connection`, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`,
`Transfer-Encoding`, `Upgrade`; strictly also any header *named in*
`Connection`, which Ouroboros does not do yet), and forwards. For CONNECT it dials the target, replies `200 Connection
Established`, and copies bytes both ways.

**Q6. What are hop-by-hop headers and why remove them?**
They describe a single connection, not the message (keep-alive, chunked
framing, proxy credentials, upgrades). The next hop is a different
connection, so forwarding them is wrong and can be a security issue
(forwarding `Proxy-Authorization` leaks credentials upstream).

**Q7. What does `Hijack` do and what can go wrong?**
It takes the raw TCP connection away from `net/http` so you can speak
your own protocol. Pitfalls: bytes the server already buffered are in the
returned `bufio.Reader` and must be consumed first (Ouroboros wraps the
conn in `readBufferedConn` for TLS); after hijacking you must write the
status line yourself; and `Server.Shutdown` no longer tracks that
connection.

**Q8. Why is `DisableCompression: true` on the transport?**
Otherwise Go adds `Accept-Encoding: gzip` and transparently decompresses,
changing both the request you are studying and the stored response. A
proxy must be transparent; display-time decompression is the UI's job.

**Q9. Why buffer whole bodies? What breaks?**
It makes capture, editing and response framing simple and exact. It
breaks streaming (SSE, long-poll, large downloads), raises memory to
body size, and delays the first byte. WebSockets fail too because
`Upgrade` is stripped. The fix is tee-streaming with a capped capture
buffer.

**Q10. How do you frame a response you send back inside a MITM'd
connection?**
You are the HTTP/1.1 server, so you must produce valid framing. The
upstream may have been chunked or had no length; since the body is fully
read, set `Content-Length` to its exact size, remove `Transfer-Encoding`,
force `HTTP/1.1`. A wrong length either hangs the client or corrupts the
next response on that keep-alive connection. There is a test with an
upstream that flushes before writing the body.

---

## C. TLS and certificates

**Q11. Explain how HTTPS interception works.**
Short: install your own CA in the client's trust store; for each host,
sign a certificate for that name on the fly; terminate the client's TLS
with it; open a separate, verified TLS connection to the real server.
Deep: the hostname comes from SNI in the ClientHello (`GetCertificate`
callback), falling back to the CONNECT host; it goes in the SAN
(`DNSNames`, or `IPAddresses` for IPs), not the CN. Leafs are cached per
host. The chain sent includes the CA.

**Q12. Why ECDSA P-256 and not RSA?**
Leaf certs are generated on the request path; P-256 key generation is
sub-millisecond, while RSA-2048 is far slower, and P-256 is universally
supported.

**Q13. What does `MaxPathLen: 0` do?**
With `IsCA` and basic constraints, it allows this CA to sign only
end-entity certificates, not intermediate CAs. It limits what a stolen
key can mint, though a stolen key can still impersonate any site to
machines that trust it, which is why the key is 0600 and must never be
shared.

**Q14. When does MITM fail even with the CA installed?**
Certificate pinning (most mobile apps), browsers with their own stores
(Firefox, Chromium's NSS on Linux), preloaded pins, mutual TLS (the
proxy has no client cert), and protocols the proxy does not speak (HTTP/2
only clients, QUIC/HTTP3 over UDP bypasses a TCP proxy entirely).

**Q15. What happened to the CA when you renamed the project?**
The config directory moved, which would have generated a new CA and broken
trust in every browser. The loader prefers the legacy CA and copies it to
the new path; there is a test with a temporary `HOME`.

---

## D. Concurrency (Go)

**Q16. How does the proxy talk to the UI without locks?**
The UI is confined to Bubble Tea's event loop; the proxy only calls
`program.Send(msg)`. Messages either carry an ID (the UI re-reads from the
store) or a pointer the proxy no longer touches (ownership transfer after
`FlowCompleted`).

**Q17. How do you pause an HTTP request until a human decides?**
The handler goroutine creates a buffered channel of size 1, stores it in a
`sync.Map` by flow ID, notifies the UI, and `select`s on the channel and a
5-minute timer. The UI sends `forward` (with optional edits) or `drop`.
Buffer 1 means the UI's send never blocks even if the handler timed out.
I would add `r.Context().Done()` to the select so a closed tab frees the
goroutine.

**Q18. How is scope shared between hundreds of request goroutines and
the UI?**
Copy-on-write: the rules compile into an immutable `Matcher`, published
with `atomic.Pointer.Store`. Readers `Load` once and never lock; writers
build a new matcher outside the lock and swap. In-flight requests finish
on the old snapshot.

**Q19. Tell me about a data race in your code.**
`SetInterceptService` assigned an interface field from the UI goroutine
while every request read it. The suite was race-clean because no test
toggled intercept during traffic; a five-line test that does makes
`-race` fire. Interface values are two words, so torn reads can crash.
Fix: `atomic.Pointer` around a holder struct, plus a permanent
race-detector test that toggles during traffic. Lesson: the race detector only sees executed
interleavings.

**Q20. How does the recon engine wait for "all providers done or
cancelled"?**
`WaitGroup` for completion, plus a goroutine that does `wg.Wait()` and
closes a `done` channel, so the caller can `select` on `done` and
`ctx.Done()`. Each provider has its own `context.WithTimeout`, and the
command runner uses `exec.CommandContext` so timeouts kill processes.

**Q21. What is wrong with a shared, long-lived progress channel?**
Lifecycles. Closing it at the end of a run made the next run panic
(fixed); reading it with a one-shot Cmd that is not re-armed lets it fill
and block the engine on the fourth run (fixed by re-arming the listener
and making sends non-blocking). A per-run channel closed
by the producer, or a non-blocking send, removes both classes of bug.

**Q22. Why `SetMaxOpenConns(1)` for SQLite?**
SQLite permits one writer; a pool would just produce `SQLITE_BUSY`.
One connection serialises access in-process; WAL lets *other processes*
(the agent's `sqlite3`) read concurrently. Cost: a slow query delays every
request's save, since saves run on request goroutines.

---

## E. Data, scope and storage

**Q23. How do you match scope rules?**
Each rule (host/path/url × literal/wildcard/regex) compiles to one
anchored regexp, `^(?i:...)$` for hosts. Sort by priority descending,
exclude before include on ties, then age. First match decides; no match
is "unknown", which is not allowed. `*.x.com` also matches `x.com`.

**Q24. Is it safe to accept regexes from users in the hot path?**
In Go, yes for time: `regexp` is RE2, linear in input, no catastrophic
backtracking. The remaining risk is correctness: an invalid regex makes
`rebuild` keep the old matcher silently, so it should be rejected at
input time.

**Q25. Why ULIDs?**
Generated without coordination in any goroutine, time-sortable (index
inserts append, `ORDER BY id` ≈ capture order), 128 bits so collisions
are negligible. The UI shows the last 8 chars, the random part.

**Q26. Why WAL mode and `synchronous=NORMAL`?**
WAL lets readers and the writer proceed concurrently and is needed for
the agent reading live. `NORMAL` in WAL mode fsyncs at checkpoints, not
every commit: much faster, may lose the last transactions on power loss,
never corrupts. Right for captured traffic.

**Q27. How do migrations work?**
A `schema_migrations` table and an ordered list of SQL scripts; each
newer version runs in its own transaction with its version row.
Idempotent; transactional DDL means no half-applied schema.

**Q28. Where is scope enforced and where not?**
Enforced: HTTPS decryption, Repeater, Recon (with confirmation).
Display only: the History badge and filter. Not enforced: plain HTTP is
always proxied and recorded, and an edited intercepted MITM request can
switch hosts without a re-check. I would close the last one.

---

## F. Design, testing, security

**Q29. How is the code tested?**
135 test functions across 13 packages, all passing with `-race`. The proxy is
tested end to end with `httptest` servers (plain, intercept forward/drop,
MITM framing with a generated CA); the store against a temp SQLite file
(CRUD, concurrency, reopen, migration idempotence); scope with table-like
matcher tests; recon with fake command runners; the UI by feeding
key messages to the model and inspecting state; the MCP server through a
real MCP client over in-memory transports against a fixture written by
the production store. Gaps that let real bugs through were result delivery in the UI and
concurrent config changes; both now have tests. Still missing: one
contract test for both `Store` implementations.

**Q30. How fast is it? How would you measure?**
There are no benchmarks in the repo; I would not quote numbers I have
not measured. I would measure added latency per request (proxy vs direct,
p50/p99) with a local upstream and a load generator, MITM handshake cost
with and without a warm cert cache, memory per in-flight request with
large bodies, and SQLite save time under load. The obvious hot spots
are full buffering and the synchronous `SaveFlow` per request.

**Q31. Why is AI not inside the TUI?**
A model call is slow, can fail, needs keys, and would block or complicate
the UI. Moving it to an agent that reads the database, first through a
skill and now through `ouroboros mcp`, decouples everything: the proxy
works offline, and any agent can be used. The contract is the schema
(for the skill) or the typed tool schemas (for MCP).

**Q32. What is the threat model of letting an LLM read captured traffic?**
The traffic is attacker-controlled: a page can contain instructions
aimed at the agent (prompt injection). If the agent's tools build SQL by
string interpolation, as `query.sh` does, injected text can become SQL.
Mitigations, all implemented in the MCP server:
- a `query_only` connection;
- bound parameters with escaped `LIKE` wildcards;
- unique-prefix ID resolution;
- bounded output;
- credentials redacted by default;
- no network access;
- instructions that tell the agent captured content is untrusted data.

Be honest about the limit: the model can still ask for credentials
(`include_credentials`), so redaction is a default, not a boundary
(chapter 13).

**Q33. Why `os/exec` without a shell for recon, and is that enough?**
argv slices mean no shell metacharacter injection. Not enough on its own:
a target starting with `-` becomes an option to the tool. Validate the
target as a hostname and use `--` where supported.

**Q34. How does the UI avoid being corrupted by response bodies?**
Gzip is decoded for display, the preview is capped at 4 KB, binary
content becomes a hex dump, invalid UTF-8 is rejected, and control
characters are replaced, including C1 controls and lone CRs. Every
network field is sanitised: headers, URL, method, version, errors and
Repeater output. Gzip decompression for the preview stops at 64 KiB
(chapter 10, round 2).

**Q35. What would make this production-grade for a team?**
Bind to localhost by default, streaming bodies with caps, HTTP/2 and
WebSocket support, retention and encryption at rest for the database,
per-engagement CAs, a contract-tested `Store`, structured logging to a
file (never to the TUI's terminal), and the remaining issues listed in
chapter 10.

## G. The MCP server (chapter 13)

**Q36. What is MCP and why did you move from a skill to an MCP server?**
Short: MCP is an open protocol (JSON-RPC over stdio or HTTP) that lets
LLM apps call tools, read resources and use prompts from a server. A
skill only works in agents that support skills and give the model a
shell. An MCP server works in any client, gives the model 13 typed tools
instead of a shell, and moves the security controls into Go code I can
test.
Deep: `ouroboros mcp` uses the official Go SDK. It exposes 13 read-only
tools in five layers, 11 Markdown resources and 3 prompts. Input and
output schemas are inferred from Go structs, arguments are validated
before the handler runs, and errors come back as `isError` results so
the model can correct itself.

**Q37. How do you stop the agent from modifying or exfiltrating data?**
- **Modifying:** the connection is `query_only` (a test runs a `DELETE`
  and expects it to fail), and every value is bound.
- **Network:** the server never sends traffic. `export_curl` builds a
  command for the human to run.
- **Credentials:** redacted by default. In curl they become
  `$OUROBOROS_*` variables.
- **Output size:** paged and capped (50/500 rows, 16 KiB/1 MiB bodies,
  5,000 flows scanned).

The rest depends on the client: if it also gives the model a shell, my
server can't prevent the model from using it.

**Q38. Bound parameters fix SQL injection. Anything left?**
Yes. `LIKE` wildcards are interpreted *inside* a bound value, so a search
for `%` matches every row. I escape `\`, `%` and `_` and add
`ESCAPE '\'`. There's a test for `%` and `_` as well as classic payloads,
and another checks that a flow-ID prefix of `%` isn't treated as "any
flow".

**Q39. Why `query_only` and not `mode=ro`?**
The database runs in WAL mode. A `mode=ro` connection can't create the
`-shm` shared-memory file, so reads can fail depending on whether another
process has it open. `query_only` opens normally but rejects writes. I
also `os.Stat` the path first, because opening read-write would silently
create an empty database.

**Q40. Why must an MCP stdio server never print to stdout?**
Because stdout *is* the protocol stream. One log line corrupts the
JSON-RPC framing. Logs go to stderr (or are discarded), and the smoke
test checked that every stdout line parsed as JSON.

**Q41. How did you test it?**
- **Fixture:** written with the production `SQLiteStore`, so the schema
  can't drift.
- **Calls:** a real MCP client over `NewInMemoryTransports`, decoding
  `structuredContent`. That covers schema inference, validation, SQL,
  marshalling and error mapping in one path.
- **Specific tests:** flat schemas, injection payloads, redaction (the
  raw secret must not appear anywhere in the result), shell quoting,
  rune-safe body paging, and diff offsets.
- **Smoke test:** the built binary over real stdio.

**Q42. What would you add next?**
- A server-side `--allow-credentials` flag, so redaction becomes a
  boundary.
- A drift test between `SKILL.md` and the MCP methodology documents.
- Streamable HTTP transport with authentication for team use.
- A session with a real client.
- A tool that writes analyses back. That would need a separate,
  explicitly enabled write path, never the read-only connection.
