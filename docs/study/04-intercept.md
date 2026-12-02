# 4. Intercept: pausing a live request

## ELI10

Imagine a mail chute. Normally letters slide straight through. When you
flip the **Intercept** switch (`I`), a little door closes in the chute:
each letter stops and waits on a shelf (the **Intercept Queue**, `3`).
You pick one, maybe rewrite part of it, then either let it go (`f`,
forward) or put it in the bin (`d`, drop). If you forget about a letter
for 5 minutes, it goes in the bin by itself so the sender isn't stuck
forever.

## ELI-Fresher

### The idea

Each request is handled by its own goroutine (one per connection, from
`net/http`). To pause a request, that goroutine simply **waits on a
channel**. The UI, on a different goroutine, decides what to do and
**sends** the decision into that channel. The waiting goroutine wakes up
and continues: forward the (possibly edited) request, or answer the client
with an error.

### Step by step

```text
proxy goroutine (one per request)            UI goroutine (Bubble Tea)
─────────────────────────────────            ─────────────────────────
flow.State = intercepted
store.SaveFlow(flow)
program.Send(InterceptionRequired{id}) ───►  GetFlow(id) from store
ch := make(chan InterceptResult, 1)          add to Intercept Queue, open pane
interceptCh.Store(id, ch)                    user: enter → floating editor
select {                                     user: e (edit), f (forward)
  case r := <-ch:            ◄───────────    proxy.HandleInterceptCommand(...)
  case <-time.After(5m): drop                  → ch <- {Action:"forward", Edited}
}
apply edits (method, URL, headers, body)
forward upstream, record, reply
```

### The decision type

```go
type InterceptResult struct {
    Action string             // "forward" or "drop"
    Edited *msg.EditedRequest // nil = forward unchanged
}
```

`EditedRequest` carries `Method`, `URL`, `Headers`, `Body`. Empty or nil
fields mean "keep the original", so forwarding from the queue without
opening the editor sends `Edited: nil` and nothing changes.

### What decides *which* requests pause

`intercept.Service` has one method, `Evaluate(*Flow) bool`.
`intercept.Matcher` walks an ordered list of rules (optional method,
host regex, path regex); the **first matching rule decides**; no match
means **do not intercept**. Today the UI uses only two configurations:

- off: `NewMatcher(nil)` (nothing matches → nothing pauses)
- on (`I`): one rule `{Allow: true, Host: ".*"}` (everything pauses)

The rule engine supports finer rules ("only POSTs to `/api`"); the UI does
not expose them yet.

## ELI-Professional

### Why a buffered channel of size 1

`ch := make(chan InterceptResult, 1)`. The UI's send must **never block
the UI goroutine**. With capacity 1, the first send always succeeds
immediately even if the proxy goroutine has not reached its `select` yet,
or has already timed out. If the UI used an unbuffered channel and the
proxy goroutine had just timed out, the UI would freeze forever.

Remaining hazard: a **second** send to the same channel before the proxy
goroutine has drained the first would block the UI. The code avoids it by
removing the flow from the queue immediately after a decision, so the
user cannot act twice, and by deleting the map entry as soon as the
proxy goroutine wakes up.

### Why `sync.Map`

The map from flow ID to channel is written by many proxy goroutines
(`Store`, `Delete`) and read by the UI goroutine (`Load`,
`IsInterceptPending`). The access pattern is "each key written once,
read a few times, deleted": exactly what `sync.Map` is optimised for
(disjoint keys, no global lock contention). A `map` + `sync.Mutex` would
also be fine.

### The 5-minute timeout

A paused request holds a client connection, a goroutine, and the browser
tab's patience. Without a deadline, closing the UI pane or forgetting a
request would leak them forever. On timeout the flow is marked `dropped`,
saved, and the client gets `504 Gateway Timeout` (plain HTTP); in the MITM
loop the sub-request is skipped and the loop continues reading the next
request on that connection.

Note the wait does **not** watch `r.Context().Done()`: if the browser
gives up (tab closed), the goroutine still waits the full 5 minutes.
Adding `case <-r.Context().Done():` to the `select` would release it at
once.

### How edits are applied

Plain HTTP (`proxy.go`): each non-empty field replaces the original on
both the stored flow and the outgoing `*http.Request`; the body variable
used for forwarding is swapped. MITM (`mitm.go`): same, plus if the
edited URL contains a **different host**, the upstream target host is
changed too. That means an edit can redirect an intercepted HTTPS request
to another server. Interesting consequence: that new host was **not**
re-checked against scope. If asked "what would you harden?", this is a
good one.

### The plain-HTTP `Content-Length` bug (fixed)

The plain-HTTP path used to keep the **original** length:

```go
outReq.ContentLength = r.ContentLength                         // before
outReq.Body = io.NopCloser(strings.NewReader(string(reqBody))) // edited body
```

Editing a body to a different length made Go's transport refuse to send
it (`http: ContentLength=5 with Body length 25`): the flow failed and the
browser got `502`. The MITM path was already right
(`outReq.ContentLength = int64(len(reqBody))`). The fix builds the
request with `bytes.NewReader(reqBody)`, so the length always comes from
the bytes actually sent; `TestInterceptForwardWithEditedBodyOfDifferentLength`
guards it (chapter 10, bug 3).

### The UI side

- `msg.InterceptionRequired` carries only the **ID**. The UI re-reads the
  flow from the store (`GetFlow`), so it gets a stable snapshot instead of
  a pointer the proxy goroutine is still mutating (with SQLite it is a
  fresh copy; with the in-memory store it is the same pointer).
- The **Intercept Queue** (`tui/intercept.go`) is a table of paused flows.
  On the first intercepted flow the app opens it as a split pane
  automatically (`e6378d3`: "queue instead of piling split panes").
- `enter` opens a **floating** detail editor (a centered modal, 84 % × 86 %
  of the screen), so the queue stays visible underneath.
- In the editor: `e`/`i` enters insert mode on method / URL / headers /
  body, `tab`/`j`/`k` moves between fields, `f` forwards *with edits*
  (even from insert mode), `d` drops, `r` swaps to a Repeater on the same
  flow, `esc`/`q` closes the overlay **without** deciding (the request
  stays paused).
- **Repeater on a paused flow:** if you send from a Repeater whose flow is
  still pending, the app routes the edits into the intercept channel
  instead of making a separate request (`app.go`, `repeaterSendMsg`), so
  "edit in Repeater, then send" also releases the original.
- `C` in the queue drops everything pending.

### Flow states recap

```text
pending ──(intercept matches)──► intercepted ──f──► completed / failed
   │                                  ├────d──────► dropped
   │                                  └──5 min────► dropped
   └──(no intercept)──────────────────────────────► completed / failed
```

A flow is saved **twice** when intercepted (once as `intercepted`, once
final). `INSERT OR REPLACE` makes that an update in SQLite. The in-memory
store used to append instead, so the flow appeared twice; it now replaces
by ID (chapter 10, bug 6).

### Thread-safety of turning intercept on

`setInterceptEnabled` builds a new `intercept.Matcher` and calls
`proxy.SetInterceptService`. Proxy goroutines read the service on every
request. It used to be a plain struct field, which was a **data race**
(proven with `go test -race`; chapter 9). It is now stored in an
`atomic.Pointer[interceptHolder]` and read with one `Load` per request
(`shouldIntercept`), the same pattern the scope matcher uses.
