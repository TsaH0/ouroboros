# 9. Concurrency: who owns what

## ELI10

Ouroboros is a busy kitchen. Many cooks (one per customer order) work at
the same time. There is **one waiter** who talks to you and writes on the
menu board. Cooks never write on the board; they hand the waiter a note.
Some things are shared by everybody, like the recipe book (scope rules).
Instead of letting people scribble in the recipe book while others read
it, Ouroboros prints a **fresh copy** whenever a recipe changes and swaps
it onto the shelf in one motion; anyone already reading keeps their old
copy until they finish.

We found one place where a cook could read a sign at the very moment the
waiter was replacing it. That is a **data race**, and this chapter shows
how we caught it and fixed it.

## ELI-Fresher

### Every goroutine in the program

| Goroutine | Started by | Lives for | Does |
|---|---|---|---|
| main | runtime | whole program | wiring, then `program.Run()` (blocks) |
| Bubble Tea event loop | `program.Run` | whole program | the only caller of `Update` / `View` |
| Bubble Tea input reader | Bubble Tea | whole program | reads the terminal, sends key Msgs |
| Cmd goroutines | Bubble Tea, one per Cmd | one Cmd | replay a request, run recon, wait for progress |
| proxy listener | `go server.ListenAndServe()` | whole program | accepts TCP connections |
| per connection | `net/http` | one client connection | `ServeHTTP`: plain HTTP, CONNECT, MITM loop |
| tunnel copiers | `handleConnect` | one blind tunnel | two `io.Copy`, one per direction |
| recon providers | `Engine.Run` | one provider run | `exec` a tool, parse output |
| recon waiter | `runProviders` | one phase | `wg.Wait()` then close `doneCh` |
| upstream transport | `http.Transport` | pooled conns | reading/writing upstream connections |

### Every shared thing and how it is protected

| Shared state | Writers | Readers | Protection |
|---|---|---|---|
| UI model (`AppModel` and all panes) | event loop | event loop | **confinement**: one goroutine only |
| scope rules list | event loop (UI edits) | event loop | `scope.Manager.mu` (`sync.Mutex`) |
| compiled scope matcher | event loop (`rebuild`) | every proxy goroutine | `atomic.Pointer[Matcher]` + immutability |
| intercept channels map | proxy goroutines | event loop | `sync.Map` |
| one intercept channel | event loop (send) | one proxy goroutine (receive) | channel, buffer 1 |
| leaf cert cache | proxy goroutines | proxy goroutines | `sync.Map` |
| database | proxy goroutines, event loop | same + external `ouroboros mcp` (≤ 4 `query_only` connections) and `query.sh` | `database/sql` (1 connection) + SQLite WAL |
| memory store | proxy goroutines, event loop | same | `sync.RWMutex` |
| recon findings | provider goroutines | engine | `sync.Mutex` + `WaitGroup` |
| recon cache | engine | engine, UI | `sync.RWMutex` |
| intercept service | event loop (`SetInterceptService`) | every proxy goroutine | `atomic.Pointer[interceptHolder]` (was unprotected: a data race, fixed) |

## ELI-Professional

### Pattern 1: confinement plus message passing (the UI)

"Do not communicate by sharing memory; share memory by communicating."
The proxy never touches UI state. It calls `program.Send(msg)`, which
puts the message on Bubble Tea's internal channel; the event loop applies
it in `Update`. No locks are needed in any UI code because only one
goroutine ever runs it.

The weak spot is **what the message carries**. `FlowStarted` and
`FlowCompleted` carry a `*model.Flow` pointer. After `FlowCompleted`, the
handler does not touch the flow again, so the UI owning it from then on
is safe (ownership transfer). `FlowStarted` is sent early and the handler
keeps mutating the flow (state, response, duration); if any pane ever
starts reading `FlowStarted` flows, that becomes a race. Sending a copy
(`f := *flow; Send(FlowStarted{&f})`) or only the ID removes the hazard.
`InterceptionRequired` already sends only the ID, and the UI re-reads the
flow from the store.

### Pattern 2: copy-on-write with an atomic pointer (scope)

Readers do one atomic load and then read an immutable `Matcher`. Writers
build a new `Matcher` from a copy of the rules and `Store` it. This is
read-copy-update (RCU). The proxy's hot path is lock-free and can never
observe a half-updated rule list. Chapter 5 has the code.

### Pattern 3: a channel as a one-shot "future" (intercept)

Each paused request creates `ch := make(chan InterceptResult, 1)` and
publishes it in a `sync.Map` under its flow ID. The `select` with a
5-minute `time.After` is a wait-with-deadline. Buffer size 1 guarantees
the UI's send never blocks. Chapter 4 has the details.

(`time.After` in a `select` allocates a timer that, before Go 1.23, was
not garbage-collected until it fired, so many short-lived intercepts held
timers for 5 minutes each. Since Go 1.23 unreferenced timers are
collectable, so on this Go version it is fine. `time.NewTimer` + `Stop`
is the explicit form.)

### Pattern 4: fan-out / fan-in with a WaitGroup (recon)

```go
for _, pm := range providers {
    wg.Add(1)
    go func(meta ProviderMetadata) {
        defer wg.Done()
        ctx, cancel := context.WithTimeout(ctx, timeout); defer cancel()
        findings, err := meta.Provider.Run(ctx, target)
        mu.Lock(); statuses = append(...); findings... ; mu.Unlock()
    }(pm)
}
go func() { wg.Wait(); close(doneCh) }()
select { case <-doneCh: case <-ctx.Done(): return ctx.Err() }
```

The extra goroutine that waits and closes `doneCh` lets the engine wait
for "all done **or** cancelled" in one `select`, which `wg.Wait()` alone
cannot do. The cost: on cancellation, provider goroutines are abandoned,
not joined (see chapter 8 for why that can leak).

### The data race we found, how we proved it, and the fix

```go
// UI goroutine, on 'I':
func (p *Proxy) SetInterceptService(svc intercept.Service) { p.interceptSvc = svc }

// every proxy goroutine, on every request:
if p.interceptSvc != nil && p.interceptSvc.Evaluate(flow) { ... }
```

A plain interface field written by one goroutine and read by others with
no happens-before relation. Go's memory model says the program's
behaviour is then undefined; in practice an interface value is two words
(type pointer + data pointer), so a reader can see a **torn** value (new
type, old data) and crash.

`go test -race ./...` passes on the repo because no test toggles intercept
while requests are in flight. A five-line test that does exactly that
(run 20 requests through the proxy while another goroutine calls
`SetInterceptService` in a loop) makes the race detector report:

```text
WARNING: DATA RACE
Read at ... by goroutine 29:   proxy.(*Proxy).handleHTTP()  proxy.go:131   (line numbers before the fix)
Previous write ... by goroutine 26: proxy.(*Proxy).SetInterceptService()  proxy.go:75
```

**Lesson worth saying in an interview:** the race detector only finds
races that your tests *execute*. A test suite that is race-clean is not
proof of a race-free program; you need tests that drive the concurrent
paths deliberately.

**Fix (done):** the field is now `atomic.Pointer[interceptHolder]`, where
`interceptHolder` is a one-field struct wrapping the `intercept.Service`
interface (`atomic.Pointer` needs a concrete type). Requests call
`shouldIntercept`, which does one `Load()`. Same pattern as scope, so the
two shared configs are now consistent. The probe became a permanent test,
`TestSetInterceptServiceDuringTraffic`, which is clean under `-race`.

The same goes for `SetCA` and `SetProgram`: they are only called before
the server starts, so they happen-before every request (the `go`
statement that starts the listener creates the edge). Safe, but only by
call order, which is worth a comment.

### SQLite and `database/sql`

`*sql.DB` is safe for concurrent use; `SetMaxOpenConns(1)` makes callers
queue for the single connection. The proxy goroutines and the UI
therefore serialise on database access. Because a `SaveFlow` happens on
every request **on the request's goroutine**, a slow disk directly adds
latency to proxied requests, and a long `ListFlows` (all bodies, chapter
6) blocks every in-flight request's save until it finishes. A
single-writer goroutine with a buffered channel of flows would decouple
them.

### Blocking calls on the UI goroutine

Bubble Tea redraws only between `Update` calls, so anything slow inside
`Update` freezes the screen. Things currently done synchronously in
`Update`:

- `store.GetFlow` on each intercepted flow, `store.ClearFlows` on wipe,
  `scopeMgr.AddRule` (an SQLite write), project JSON reads/writes.
- `ListFlows` when a new History pane opens (reads every body).

All are fast on a small database; the recon run and the replay already
moved to Cmds after a real freeze (`f6af54e`: "keep recon input off the
synchronous command path"; `TestAppReconTypingDoesNotBlock`).

### Shutdown

`main` uses `signal.NotifyContext` for SIGINT/SIGTERM and passes the
context to Bubble Tea. When the UI exits, `server.Shutdown` gets 5
seconds. `Shutdown` does **not** wait for hijacked connections (tunnels
and MITM loops), and parked intercept goroutines are not woken; the
process simply exits. Acceptable for a desktop tool; for a service you
would track hijacked connections and close them.
