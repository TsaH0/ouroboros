# 4. Intercept: pausing a live request

## Easy

Imagine a mail chute. Normally letters slide straight through. When you flip
the **Intercept** switch (`T`), a small door closes: each letter stops and waits
on a shelf, the Intercept queue (`4`). You pick one, maybe rewrite part of it,
then let it go (`f`, forward) or throw it away (`d`, drop). If you forget a
letter for five minutes, it is thrown away, so the sender doesn't wait forever.

The same can be done with the answers on their way back.

## Medium

### The idea

Every request is handled by its own goroutine. To pause a request, that
goroutine simply **waits on a channel**. The UI runs on another goroutine. When
you decide, it **sends** your decision into the channel, and the request
continues.

```text
request goroutine                              UI goroutine
─────────────────                              ────────────
state = intercepted, save the flow
create a channel, store it under the flow ID
publish InterceptionRequired{ID}   ────────►   load the flow, add it to the queue
wait for one of:                               you press enter, edit, press f
  a decision               ◄───────────────    HandleInterceptCommand(...)
  the client leaving
  the proxy closing
  5 minutes passing
apply the edits, send upstream
```

### What you can decide

```go
type InterceptResult struct {
    Action string             // "forward" or "drop"
    Edited *msg.EditedRequest // nil: forward unchanged
}
```

`EditedRequest` has a method, URL, headers and body. A field you did not touch
stays empty, and the original is used.

### Which messages pause

`intercept.Matcher` goes through an ordered list of rules that can test the
method, host, path and content type. The first matching rule decides. If none
matches, the message is not paused.

The UI uses only two settings: pause nothing, or pause everything. The finer
rules exist in the code and are tested, but no screen offers them yet.

Responses have their own switch, under `:options`.

### Flow states

```text
pending ──► intercepted ── forward ──► completed or failed
   │                    └─ drop, timeout ──► dropped
   └── not paused ───────────────────► completed or failed
```

## In depth

### Why the channel has room for one message

With `make(chan T, 1)`, the first send succeeds immediately, even if the
request goroutine isn't waiting yet or has just given up. An unbuffered channel
could freeze the UI in exactly that moment.

A *second* decision for the same flow could still block, because nobody reads
it. `decideOn` therefore sends without blocking:

```go
select {
case ch.(chan T) <- v:
default: // already decided: the first decision wins
}
```

The guard is `TestInterceptCommandsNeverBlockTheCaller`.

### Register first, announce second

`waitFor` stores the channel **before** it publishes the event. In the opposite
order, a very fast decision would find no channel and get lost, and the request
would wait for five minutes. `TestImmediateInterceptDecisionIsNotLost` covers
this.

The function is generic, `waitFor[T any]`, because requests and responses need
different decision types but the same waiting logic.

### Four ways out

| What happens | Recorded reason | Client gets |
|---|---|---|
| You decide | none | the response, or 403 for a dropped request |
| The client leaves | `client disconnected` | nothing, it is gone |
| Ouroboros closes | `proxy shutting down` | 403 |
| Five minutes pass | `intercept timeout` | 504 |

The numbers are for requests. A dropped response is always answered with 502.

`defer m.Delete(id)` and `defer timer.Stop()` clean up on every path, so
nothing outlives the wait.

One gap to know: for HTTP/1.1 inside TLS, the context belongs to the CONNECT
request, and after `Hijack` nobody watches that socket. If the browser tab
closes during a pause, only the timer or a shutdown ends the wait. HTTP/2
streams don't have this problem.

### Why a `sync.Map`

Many request goroutines add and delete entries while the UI looks them up. Each
key is written once and deleted once, which is the case `sync.Map` was made
for. A plain map with a mutex would work too.

### Edits cannot leave the scope

`ResolveEditedURL` resolves the URL you typed against the original one. It
returns an error if the new URL is not in scope. (If the original was already
out of scope, you may still edit the request, as long as the host stays the
same.) Both the UI and the proxy call this function: the UI can then show the
problem while the request stays paused, and the proxy makes sure the rule holds
even if the UI has a bug.

An edit also applies to one request only. An earlier version stored the edited
host for the whole connection, so every later request on it went to the wrong
server (chapter 10, round 3).

### What happens to the body

- **Untouched fields are not sent back.** `interceptEdits` compares your
  version with the captured one. A binary body you didn't change is therefore
  forwarded byte for byte, not as the text an editor would have made of it.
- **The length is computed from the bytes that are sent.** It was once copied
  from the original request, and every edit that changed the length failed
  (chapter 10, bug 3).
- **Bodies over 10 MiB** are only partly in memory. You can edit the headers,
  and the body is streamed on unchanged. The body itself is locked.
- **Truncated and live responses** are never paused.

### The UI side

- The event carries only the ID. The UI loads the flow from the store and so
  gets its own copy.
- If loading fails, the flow still appears in the queue. The client is waiting,
  so you must be able to release it.
- The queue opens by itself the first time something pauses. `Enter` opens a
  floating editor above it, so the queue stays visible.
- `Esc` closes the editor **without** deciding. The request stays paused.
- `C` drops everything in the queue.
- If you send a paused flow from the Repeater, the original is released with
  your edits instead of a second request being sent.

### Switching interception on is thread-safe

The switch replaces the whole rule set. Request goroutines read it on every
request, so it lives in an `atomic.Pointer`. It used to be an ordinary field,
which was a data race (chapter 9).

### Tests to know

| Test | Protects |
|---|---|
| `TestProxyCloseUnblocksPendingIntercept` | Shutdown while something is paused |
| `TestInterceptEditCannotRetargetOutOfScope` | The scope check on edits |
| `TestHeaderEditKeepsBodyBeyondCaptureLimit` | Editing headers of a large upload |
| `TestResponseInterceptForwardEditedAndDrop` | Response interception |
| `TestSetInterceptServiceDuringTraffic` | The switch, under the race detector |
