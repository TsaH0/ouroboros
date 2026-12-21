# 14. Design lab

Reading a chapter is not the same as understanding it. This chapter has three
exercises, a mock interview and a plan for rebuilding the core yourself.
Everything runs on your own machine with made-up data.

Be careful with words like *complete*, *limited*, *read-only* and *in scope*.
They sound like guarantees. A good interviewer will ask what exactly each one
guarantees, so practice being precise.

## Easy

You send a book to a friend and keep a copy of the first page for your records.
Your friend must still get the whole book. A small record is a sensible choice.
A small delivery is a bug.

## Medium

A client sends `abcdef`, and the record may hold four bytes. The proxy reads
**five**, to find out whether there are more than four. It then

- records `abcd`,
- sends `abcde` (what it has read), then `f` (what it hasn't).

What happens to the `e` if the code forwards the *recorded* copy and then the
rest? It disappears. That is the case worth testing.

## In depth

### Lab A: what is recorded, and what is delivered?

**Read:** `exchange` in [`exchange.go`](../../internal/proxy/exchange.go), then
`readBodyPrefix`, `captured` and `forwardBody` in
[`proxy.go`](../../internal/proxy/proxy.go).

**Do:**

1. Write the two assertions first: `recorded == prefix` and
   `delivered == original`.
2. Try bodies of length 0, exactly the limit, one more, and a source that fails
   in the middle.
3. Compare your test with
   [`body_limit_test.go`](../../internal/proxy/body_limit_test.go), which uses a
   limit of 16 bytes.

**Then answer:**

- *What does "completed" mean?* An ordinary response is recorded as completed
  **before** it is written to the client. The word means "the server answered
  and we recorded it", not "the client received everything". How would you show
  the difference? One idea is a separate delivery status.
- *Does the limit bound the memory of the whole program?* No, only that of one
  body. A hundred parallel requests can still hold a hundred times as much. What
  would you add?
- *Does the limit help with the time to the first byte?* No. Bodies below it are
  still collected first. Only live streams are passed on immediately.

### Lab B: who owns a paused request?

**Read:** `waitFor` and `decideOn` in
[`proxy.go`](../../internal/proxy/proxy.go).

**Do:** Write tests for these cases, without using `sleep` to create an order:

1. a decision,
2. a second decision for the same flow,
3. a client that leaves,
4. a shutdown during the pause,
5. a decision that arrives *immediately* after the announcement.

Compare with `TestProxyCloseUnblocksPendingIntercept` and
`TestImmediateInterceptDecisionIsNotLost`.

**Then compare designs:**

| Alternative | Attractive because | Problem |
|---|---|---|
| One channel for all decisions | Fewer objects | Someone has to find the right waiter and handle stale messages |
| The UI writes to the connection | No waiting goroutine | A slow client would freeze the UI |
| One channel per request (chosen) | Clear ownership | Order of registration, timeouts and cleanup need care |

**Follow-up:** `Proxy.Close` and `http.Server.Shutdown` do different things.
Explain which connections each of them ends.

### Lab C: what does each boundary really guarantee?

For each statement, say what is true and what is not. Then check the answers.

| Statement | Precisely |
|---|---|
| "The store is thread-safe." | Its maps and slices are. A flow it returns is a pointer and not a copy, so callers must not change it. The proxy hands over a copy when saving, which keeps this safe. |
| "WAL means nobody waits." | Readers in *other processes* don't block the writer. Inside the process, everything queues for one connection. |
| "The scope protects other hosts." | It controls decryption and what the tools send. Plain HTTP and unopened tunnels still pass, and invisible mode decrypts without checking. |
| "The matcher is atomic, so scope is enforced." | Atomic means that readers see complete rules. Whether a rule is *checked* depends on each place that sends something. |
| "The MCP server is read-only." | It can't write to the database or use the network. The agent may have other tools. |
| "Credentials are redacted." | Certain *headers* are. URLs and bodies are not. |
| "Events can't get lost." | They can, if a queue is full. The database is the real record. |

### Mock interview

| Question | What a good answer contains |
|---|---|
| Why was the body limit bug easy to miss? | Small bodies worked, and the record was limited as intended. Only a test that checks both sides with a body over the limit shows it. |
| Why not always read the whole body first? | It is simpler, and rules need it. But memory and waiting time grow, and endless streams never arrive. |
| What does the atomic matcher solve? | Reading without locks, and never seeing half a change. It says nothing about where the check happens. |
| Why SQLite and not a database server? | One user, one file, no installation. For several users I would look at permissions, retention and parallel writes first. |
| Why may the bus lose events? | The alternatives are to slow down the browser or to use unlimited memory. The data itself is saved before. |
| What would you improve first? | Choose *one*, such as streaming ordinary bodies. Say who benefits, what could break, which test you would write, and how you would measure success. |

### Build the core yourself

In an empty directory, without looking at the original:

1. A function that splits a body into "keep" and "deliver".
2. An HTTP handler that forwards to a local `httptest` server.
3. An in-memory store with an upsert.
4. Events with copies, and a fake UI that reads them slowly.
5. A pause with a decision, a timeout and a shutdown.
6. SQLite with one migration.

Write the test first at every step. You need no certificates, no external tools
and no real traffic. Afterwards, compare your version with the original and
explain every difference.

### Run the relevant tests

```sh
go test -race ./internal/store ./internal/scope ./internal/intercept ./internal/workspace
go test -race ./internal/proxy -run 'BodiesLargerThanCaptureLimit|ReadBodyPrefix|PendingIntercept|DecisionIsNotLost'
```

Remember what a passing run means: these cases work. The race detector doesn't
prove that no races exist, and local servers don't behave like the whole
internet.
