# 15. The fuzzer: many requests, under control

## Easy

You have a letter that says "Please show me order **1**", and the answer is your
own order. What happens with order 2, or 17, or 500? The fuzzer writes all those
letters for you and lays the answers side by side.

Reading 500 answers would take all day, so it first sends the original letter
three times to learn what a normal answer looks like. Then it points at the few
that are different.

Because it writes so many letters, it has manners:

- It writes only to addresses that are **on your list by name**.
- It sends at a steady pace, and never too many at once.
- You can hold it or stop it at any moment.
- If nobody answers 20 times in a row, it stops by itself and asks you.

## Medium

### The parts

```text
request with §1§ ──► Template ──┐
payload lines ──► ParsePayloads ┴─► Attack ──► results ──► UI (every 250 ms)
                                      │
                                      ▼
                     Sender = Repeater.Probe + scope check
```

| File | Job |
|---|---|
| `template.go` | Finds the marked position, puts payloads into it, suggests positions |
| `payloads.go` | Reads `@range`, `@file` and plain lines, up to a limit |
| `attack.go` | Sends: rate, workers, pause, stop |
| `compare.go` | Decides whether a response is different |

The package does not know the UI, the scope or `net/http`. It gets a function,
the `Sender`. Tests pass in a fake one and need no network.

### One attack, step by step

1. `Engine.StartFuzz` checks that a scope rule names the host (chapter 5).
2. The unmodified request is sent three times. If that fails, no payload is
   sent.
3. The **dispatcher** goroutine waits for the next tick of the rate, then hands
   the next payload to a worker.
4. A **worker** sends it, compares the answer with the baseline, and records a
   result.
5. The UI asks four times a second for results it doesn't have yet.

### What counts as different

| Mark | Meaning |
|---|---|
| `status` | A status the baseline never had |
| `length` | A length the baseline doesn't explain |
| `grep` | Your pattern matched, but not in the baseline (or the reverse) |
| `slow` | More than a second and three times slower than the slowest baseline |

## In depth

### Three limits, one loop

```go
for i := range payloads {
    if a.turn(ctx, tick) != nil { break }  // pause gate, then the rate
    select {
    case jobs <- i:                        // unbuffered: waits for a free worker
    case <-ctx.Done():
    }
}
```

- **Rate:** a `time.Ticker`. It holds at most one tick, so after a stall the
  attack continues at its pace instead of catching up with a burst.
- **Concurrency:** the number of workers.
- **Backpressure:** `jobs` has no buffer. If the target gets slow, all workers
  are busy, the dispatcher blocks, and nothing piles up. A buffered channel
  would hide the problem until it is full.

*Why not one goroutine per payload with a semaphore?* It works too, but 100,000
goroutines would exist just to wait, and pausing would have to reach all of
them.

### The pause gate

While the attack runs, `gate` is a closed channel, and receiving from it returns
at once. `Pause` replaces it with an open channel, so everyone blocks. `Resume`
closes that one. Because it is a channel, waiting for it combines with
`ctx.Done()` in one `select`, which a `sync.Cond` cannot do. That is why `Stop`
works on a paused attack (`TestStopWhilePaused`).

Workers check the gate again just before they send. Otherwise a payload handed
over a moment earlier would still go out after you pressed pause.

### Stopping cleanly

`Stop` cancels the context and waits for the workers. Requests in flight end
with an error, but that error is ours, not the target's, so it is not recorded.
The engine owns the attack, and `Engine.Close` stops it. Closing the pane only
hides it, and the top bar keeps showing `FUZZ`.

### Telling odd from normal

Comparing with a single response would mark every row on a page that contains a
clock. Three requests give a *range* of normal lengths
(`TestBaselineLearnsNaturalVariation`).

The other trap is reflection. "No results for **x**" and "No results for
**a much longer one**" have different lengths but mean the same. If the payload
occurs `n` times, up to `n × (len(payload) − len(original))` bytes are
explained. The page may have escaped the payload, so it is also looked for in
its HTML and URL forms.

Lengths are compared after decompression. A compressed length changes with the
content even when the page has the same size, and the payload can't be found in
compressed bytes.

This is a heuristic. A response with a different text of exactly the same length
is not marked; a grep pattern can catch it.

### Memory

Each result is a small record, and all are kept. Responses are big: at most
1 MiB is read of each, and 64 MiB are kept in total. When that is full, responses
that look normal are dropped first, so the interesting ones stay
(`TestKeptResponsesAreBounded`). The request can always be built again from the
template.

Results are not written to the history. Thousands of near-identical flows would
bury the real traffic, and each would go through the scanner, the site map and
the search index. `S` saves the one you care about.

### Never leaving the target

The scope is checked in the function that sends, for the first URL and for every
redirect, not only when the attack starts. So these cases are covered:

- a payload in the host name (`http://§shop.com§/`);
- a redirect to another host;
- a rule you remove while the attack runs.

`TestFuzzerNeverLeavesTheNamedHost` runs the first two against a real server
that counts visitors under a second name. One gap to admit: scope is about
names. If `shop.com` resolves to another company's server, the request goes
there.

### Tests to know

| Test | Protects |
|---|---|
| `TestWorkersAndRateAreBounded` | Never more requests, or faster, than allowed |
| `TestPauseResumeAndStop` | Nothing is sent while paused or after stopping |
| `TestDeadTargetPausesTheAttack` | 20 failures in a row pause it |
| `TestFuzzerNeedsARuleForTheHost` | The default scope is not a permission |
| `TestSnapshotsDuringAnAttack` | Reading, pausing and sending at once, under the race detector |
| `FuzzSuggest` | Marking a value never changes the request |

### Interview questions

**How do you limit the load on the target?**
A ticker limits the rate, a fixed number of workers limits concurrency, and an
unbuffered channel between them passes slowness back to the producer.

**Rate and concurrency: why both?**
They limit different things. At 10 requests per second and 30 seconds per
answer, 300 would be open at once without a worker limit. With only a worker
limit, a fast server would get thousands per second.

**What would you change for a million payloads?**
Read them from the file as they are needed instead of loading them, and store
results on disk in batches. Both cost simplicity that 100,000 don't need.

**Why did you refuse the default scope instead of just warning?**
Warnings get clicked away, and the damage would hit someone else. Naming the
host takes one key press.
