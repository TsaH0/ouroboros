# 11. Interview questions, with answers

Cover the answer, say yours aloud, then compare. Start with **Easy** for a first
sentence, use **Medium** to practice tracing, and **In depth** for follow-ups.

## Easy

- **What is a proxy?** A go-between. It takes a request on one side and passes
  it on. Ouroboros also keeps a record.
- **Why keep a record?** To examine traffic later, or repeat it with a change.
- **What does it mean to pause a request?** It waits for your decision. The wait
  must end on its own if nobody decides.

## Medium

| Question | Work through this example |
|---|---|
| Why separate delivery from recording? | Six bytes are sent, and the record may hold four. The receiver still needs all six. Test both numbers in one exchange. |
| Why does a paused request need its own identity? | A and B are paused. A decision for A must not release B. If A is gone, a late decision for it must do nothing. |
| Why save before announcing? | If the announcement is lost, the data is still there. The other way round, the UI could show something that was never saved. |
| Is "in scope" the same as "allowed"? | No. Scope is your note about a permission. It controls what the tool opens and sends, not what the law or the contract says. |

## In depth

### A. About the project

**Q1. Describe Ouroboros in 30 seconds.**
It is an intercepting proxy for web security testing that runs in the terminal,
written in Go. It opens HTTPS with its own certificate authority, records
traffic in SQLite, and lets you pause, edit and replay requests. The scope
decides what is decrypted. AI agents can query the recording through a separate
read-only server.

**Q2. Why build it when Burp and Caido exist?**
To understand the protocols by implementing them, to have a tool that works
over SSH with only a keyboard, and to try a different way of using AI: an agent
that reads a database instead of a button in the UI.

**Q3. What are you proudest of?**
Pick one and tell it as a story. Good candidates: the scope check in the hot
path (chapter 5), one pipeline for all protocols (chapter 2), or a bug you
proved and fixed (chapter 10).

**Q4. What would you do differently?**
Three things. I would build one request pipeline from the start; two copies
drifted apart and caused bugs. I would test the delivery of results before a
large refactoring. And I would use realistic test data early: compressed bodies,
endless streams and real tool output.

### B. HTTP and proxying

**Q5. How does a browser use a proxy?**
*Short:* for HTTP it sends the whole URL in the request line. For HTTPS it sends
`CONNECT host:443` and speaks TLS through the tunnel.
*Deep:* the proxy builds a new request, removes hop-by-hop headers including
those named in `Connection`, and forwards it. After a CONNECT it either copies
bytes blindly or ends the TLS connection itself.

**Q6. What are hop-by-hop headers?**
Headers that describe a single connection, such as `Connection` or
`Transfer-Encoding`. The next hop is another connection, so they must be
removed. Forwarding `Proxy-Authorization` would even give away the proxy's
password.

**Q7. What does `Hijack` do, and what can go wrong?**
It hands you the raw connection. You then have to speak HTTP yourself. Bytes the
server had already read are in a buffer and must be used first. And
`Server.Shutdown` no longer waits for the connection.

**Q8. Why `DisableCompression: true`?**
Otherwise Go requests gzip and unpacks it silently. The server would see a
different request, and the recording would differ from what was sent. Ouroboros
decodes bodies only where someone reads them.

**Q9. How do you limit memory without breaking large transfers?**
Separate what you keep from what you send. The proxy reads at most 10 MiB plus
one byte; the extra byte shows whether there is more. Up to 10 MiB go into the
record. The client gets everything: first the bytes already read, then the rest
from the socket. The first version of this limit cut off uploads, and I found it
in review because a return value was ignored everywhere.

**Q10. How does the client know where a response ends?**
By its framing: `Content-Length`, chunks, or a rule that there is no body, as
for 304. Inside TLS my proxy is the server and must get it right. A wrong length
either leaves the client waiting or damages the next response on the connection.
If delivery fails halfway, I break the connection, so a partial body can't look
complete.

**Q11. How do you proxy a stream that never ends?**
Don't wait for the end. The proxy recognizes such responses by content type,
such as `text/event-stream`, and flushes every piece immediately. It records the
first 10 MiB on the side. It cannot pause them or run rules on the body, because
both need the complete body.

**Q12. How do WebSockets work through the proxy?**
They start as an HTTP request with an `Upgrade` header. The proxy does the
handshake upstream and then copies frames in both directions, recording each. It
removes the header that offers compression; otherwise the recording would be
unreadable.

### C. TLS and certificates

**Q13. How does HTTPS interception work?**
*Short:* the client trusts my CA. For each host, the proxy signs a matching
certificate, ends the client's TLS connection, and opens its own verified one to
the server.
*Deep:* the name comes from SNI and goes into the SAN field. Certificates are
cached in an LRU keyed by CA and host. ALPN decides between HTTP/1.1 and HTTP/2.

**Q14. Why ECDSA P-256 instead of RSA?**
Keys are made while a browser waits. P-256 keys are very quick to create, RSA
keys are not. All clients support both.

**Q15. What does `MaxPathLen: 0` do?**
The CA can sign host certificates, but not other CAs. It limits what a thief can
build with the key. They could still impersonate any website to machines that
trust the CA, so the key must stay secret.

**Q16. When does interception fail although the CA is installed?**
With certificate pinning, with browsers that use their own trust store, when a
server demands a client certificate, and with HTTP/3, which runs over UDP and
bypasses the proxy.

**Q17. What if the CA file is damaged?**
Ouroboros reports an error and stops decrypting. Creating a new CA would seem
helpful, but would break every client that trusts the old one, with no visible
reason.

### D. Concurrency

**Q18. How does the proxy talk to the UI without locks?**
It publishes events on a bus. A bridge passes them to the UI, whose state belongs
to one goroutine. Events contain copies, so nothing is shared.

**Q19. What if the UI is too slow?**
Each subscriber has a limited queue. If it is full, the event is dropped and
counted. The proxy never waits. No data is lost, because the flow was saved
before the event was sent.

**Q20. How do you pause a request until a person decides?**
The goroutine creates a channel with room for one message, stores it under the
flow ID, announces the pause, and waits with `select` for a decision, the
client's disconnect, shutdown, or five minutes. The channel is stored *before*
the announcement, so a quick decision isn't lost. Extra decisions are ignored.

**Q21. How is the scope shared by hundreds of goroutines?**
The rules are compiled into an immutable matcher behind an `atomic.Pointer`.
Readers load it without a lock. A change builds a new matcher and swaps it in.

**Q22. Tell me about a data race in your code.**
Switching interception replaced an ordinary field while requests were reading
it. The race detector had always passed, because no test did both at the same
time. I wrote one that did, it failed, and an atomic pointer fixed it. The race
detector only sees what actually happens during the tests.

**Q23. How do you wait for several goroutines or a timeout?**
`WaitGroup.Wait` can't be used in a `select`. So one more goroutine waits and
then closes a channel, and `select` watches that channel and `ctx.Done()`.

**Q24. Why only one SQLite connection?**
SQLite allows one writer at a time, and several would only fight over the lock.
The price is that a slow query delays the next save. Other processes read at the
same time thanks to WAL.

### E. Scope and storage

**Q25. How are scope rules matched?**
Each rule becomes one anchored regular expression. They are sorted by priority,
with exclude first on a tie. The first match decides. No match means "unknown",
which doesn't count as permission.

**Q26. Is it safe to accept regular expressions from users?**
In Go, yes, as far as time is concerned: its engine takes linear time. What
remains is correctness. Invalid expressions are rejected when entered. If one
turns up in the database anyway, nothing is in scope until it is fixed.

**Q27. Why ULIDs?**
They can be made anywhere without asking the database, and they sort by time.
That gives chronological order, cheap index inserts, and paging by key.

**Q28. Why WAL and `synchronous=NORMAL`?**
WAL lets the MCP server read while the proxy writes. `NORMAL` syncs at
checkpoints only. A power cut can cost the last flows but can't corrupt the
database. For recorded traffic that's a fair trade.

**Q29. Why an upsert instead of `INSERT OR REPLACE`?**
`REPLACE` deletes the row first. That would delete the bodies through the foreign
key, and could change the row number the search index refers to.

**Q30. How fast is it?**
I have no benchmarks, so I won't quote numbers. I would measure the added
latency per request (median and 99th percentile) against a local server, the TLS
handshake with a cold and a warm certificate cache, memory with many large
bodies, and the time to save a flow. I'd look first at bodies being collected
before they are passed on, and at saving on the request's own goroutine.

### F. Design, testing, security

**Q31. How is it tested?**
355 test functions, run with the race detector in CI. The proxy is tested end to
end with local servers. The store runs on real files. The filter language is
checked by comparing two implementations on random queries. The UI is tested by
sending it messages and looking at the result. The MCP server is tested through
a real MCP client.

**Q32. Why is there no AI in the UI?**
Model calls are slow, can fail, and need keys. In a separate process they can't
affect the proxy, and any agent can be used.

**Q33. What is dangerous about letting an AI read captured traffic?**
The traffic is written by strangers. A page can contain instructions meant for
the agent. So the agent gets narrow tools instead of a shell: bound SQL
parameters, a connection that rejects writes, limited output, no network, and
hidden credential headers. It is not perfect. URLs and bodies are not redacted,
and I can't control what other tools the agent has.

**Q34. You start external programs. Is that safe?**
Arguments are passed as a list and never through a shell. That isn't quite
enough: a target that starts with `-` would be read as an option, so it is
rejected. The same applies to technology names, which come from the scanned
server.

**Q35. How do you protect the terminal from response data?**
Everything from the network is cleaned before drawing, including headers and
error messages. Control characters are replaced, binary data becomes a hex dump,
and unpacking stops at a limit.

**Q36. What is missing for use by a team?**
Encryption of the database, limits on how long data is kept, separate CAs per
engagement, user accounts, and a server that tracks its hijacked connections
during shutdown.

**Q37. You run other people's extension code in the proxy. How?**
In Starlark, a small language that can only use what the host provides. There
are no files, no network and no clock. Steps and time are limited. If a script
fails, its changes are undone and the traffic continues.

### G. The MCP server

**Q38. What is MCP, and why not stay with the script?**
MCP is an open standard that lets AI applications use tools and data. The script
needed a shell, so the agent could run anything. The server offers 15 read-only
tools with defined inputs and works with every MCP client. And the security
rules are in Go code that I can test.

**Q39. How do you stop the agent from changing or leaking data?**
The connection is `query_only`, and a test tries a `DELETE`. The server sends
nothing over the network. Credential headers are hidden, and only the person who
starts the server can allow them, with `--allow-credentials`. The model can't
switch that on itself.

**Q40. Bound parameters prevent SQL injection. Is anything left?**
Yes: `%` and `_` keep their special meaning in `LIKE`, even in a bound value. A
search for `%` would match everything. They are escaped, and a test checks it.

**Q41. Why `query_only` and not `mode=ro`?**
In WAL mode, readers need a shared-memory file. A read-only connection can't
create it, so reading may fail. `query_only` opens normally and rejects writes.
The server also checks that the file exists, because SQLite would otherwise
create an empty one.

**Q42. Why must the server never print to standard output?**
Because that *is* the protocol stream. One log line would break the connection.
Logs go to standard error or nowhere.

**Q43. How did you review a large change written by someone else?**
Commit by commit, with all tests passing at the start. For each fix I asked: "what
does this change for the bytes on the wire?" That's how I noticed that the new
memory limit also cut off the data. I wrote a failing test, fixed that part, and
kept the rest.
