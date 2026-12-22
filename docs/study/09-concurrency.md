# 9. Concurrency: who owns what

## Easy

Ouroboros is a busy kitchen. Many cooks work at once, one per order. There is
**one waiter** who talks to you and writes on the menu board. Cooks never write
on it. They put a note on a conveyor belt, and the waiter picks it up.

If the belt is full, a cook throws the note away and carries on. An order must
never wait for a note.

Everyone reads the same recipe book (the scope rules). Nobody edits a book
while others are reading. When a recipe changes, a **new copy** is printed and
swapped in one motion. Whoever is still reading keeps the old copy until they
are done.

## Medium

### The goroutines

| Goroutine | How many | What it does |
|---|---|---|
| `main` | 1 | Builds everything, then waits for the UI |
| UI event loop | 1 | The only one that runs `Update` and `View` |
| UI commands | one per `Cmd` | Repeater sends, Recon runs |
| Bridge | 1 | Passes events from the bus to the UI |
| Engine consumer | 1 | Feeds logger, site map and scanner |
| Scanner workers | 2 | Run the checks |
| HTTP connections | one per connection or HTTP/2 stream | Run `exchange()` |
| Tunnels and WebSockets | 2 per connection | Copy one direction each |
| WebSocket resend | 1 reader per send | Reads replies until the connection closes |
| Fuzzer | 1 dispatcher and up to 32 workers | Hand out and send payloads |
| Recon providers | one per tool | Run a program and read its output |

### Shared data and its protection

| Data | Protection |
|---|---|
| UI state | Only one goroutine touches it |
| Scope matcher, intercept rules, hooks, options | `atomic.Pointer` to an immutable value |
| Scope rule list | Mutex |
| Paused flows | `sync.Map` of channels |
| Certificate cache | Mutex |
| Event bus subscribers | `RWMutex`; one bounded queue each |
| Site map, logger | `RWMutex` |
| Memory store | `RWMutex` |
| Session macro values | Mutex; one shared run per value |
| Fuzzer results | Mutex; the UI fetches copies |
| Recon cache | `RWMutex`, with a second check before deleting |
| SQLite | One connection in the process; WAL between processes |
| Shutdown signal | A context, canceled once |

## In depth

### Pattern 1: one owner, and messages

The UI needs no locks because only one goroutine touches its state. Everything
else sends it messages.

What matters is **what a message contains**. If an event carried a pointer to a
flow the proxy is still changing, two goroutines would share it. The proxy did
exactly that at first, and it was safe only by luck: nobody read those events.
Now every event carries `flow.Snapshot()`, a copy. The store gets its own copy
too, because a paused flow keeps changing after it is saved.

### Pattern 2: replace instead of modify

Data that is read on every request but rarely changed is never modified in
place. A change builds a new value and publishes it with `atomic.Pointer.Store`.
Readers call `Load` once and work with what they got.

This is used for the scope matcher, intercept rules, hooks and proxy options.
Readers never wait, and they never see a half-finished change. The one rule:
**nobody may modify a value after publishing it.**

### Pattern 3: a channel as a promise

A paused request creates a channel with room for one decision, stores it under
the flow ID, and waits with `select` for the decision, the client, the shutdown
signal or a timer. Chapter 4 has the details.

### Pattern 4: publish without waiting

```go
select {
case s.ch <- e:
default:
    s.dropped.Add(1)
}
```

What should happen when a consumer is too slow? There are three choices: wait,
use unlimited memory, or lose something. For a proxy, waiting would slow down
your browser, and unlimited memory ends in a crash. So the bus loses the event,
and counts it.

That is acceptable because the database is the real record: a flow is saved
*before* its event is published. A lost event means a missing row on the screen,
not missing data. The queues are large (16,384 for the engine, 8,192 for the
UI), so it takes a long stall.

### Pattern 5: wait for everyone, or give up

Recon starts one goroutine per tool. `WaitGroup.Wait()` cannot be combined with
a timeout, so one more goroutine turns it into a channel:

```go
go func() { wg.Wait(); close(doneCh) }()
select {
case <-doneCh:
case <-ctx.Done():
    return ctx.Err()
}
```

If the run is canceled, the providers are not waited for. They end by
themselves, because `exec.CommandContext` kills their programs.

### Pattern 6: one flight for everyone

A session rule may log in to get a token. If 20 requests find the token expired,
20 logins are wasteful, and wrong when each login invalidates the token of the
one before. The first request starts the macro and leaves an entry with a `done`
channel; the others find the entry and wait for the channel. The macro doesn't
use the first request's context, because that client may leave while others
wait. (`TestConcurrentRequestsShareOneMacroRun`,
`TestCancelledRequestDoesNotFailTheOthers`)

### Pattern 7: workers behind an unbuffered channel

The fuzzer combines a rate limit, a worker limit and a pause button.
[Chapter 15](15-fuzzer.md) explains it.

### The data race we found

Switching interception on used to assign an ordinary field while request
goroutines were reading it. Go makes no promise about what a reader sees then.
An interface value consists of two words, so a reader could get the type of the
new value with the data of the old one.

`go test -race` had always passed, because no test switched interception
*during* traffic. A small test that did so failed immediately. The field became
an `atomic.Pointer`, and the test stayed as
`TestSetInterceptServiceDuringTraffic`.

**The lesson:** the race detector finds only races that actually happen while
the tests run. A clean result says nothing about code paths no test exercises
concurrently.

### Check, then act

The Recon cache once read an entry under the read lock, saw that it had expired,
released the lock, took the write lock, and deleted it. In the gap, another
goroutine could have stored a fresh result, which was then lost. The fix is to
check again under the write lock. An `RWMutex` cannot be upgraded, so this
pattern comes up often.

### The database

`SetMaxOpenConns(1)` puts all database calls of the process in one queue.
Because a flow is saved on the goroutine of its request, a slow disk or a long
query delays the browser a little. A separate writer goroutine would decouple
the two, at the price of losing the last flows in a crash. For now, simplicity
won.

### Shutting down

1. `Proxy.Close` cancels the proxy's context. Every paused request wakes up and
   answers its client. HTTP/2 connections, WebSockets and tunnels are closed.
2. `Server.Shutdown` waits up to five seconds for ordinary requests.
3. The bridge stops.
4. The engine stops a running fuzzer attack and its consumer, lets the scanner finish its queue, and closes
   the bus.
5. The store is closed last.

The order matters: whoever produces work stops before whoever consumes it.
`Server.Shutdown` does not know about hijacked connections. Tunnels and
WebSockets register with the proxy's context (`context.AfterFunc`) and are
closed by step 1. HTTP/1.1 inside TLS is not waited for and ends with the
process, which is fine for a desktop tool. A server would have to track it.
