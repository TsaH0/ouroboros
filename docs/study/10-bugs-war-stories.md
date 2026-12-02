# 10. Bugs we hit (war stories)

Interviewers love "tell me about a hard bug". Each story below has the
same shape: **symptom → how it was found → root cause → fix → how we made
sure it never comes back.** Learn three or four well.

The second half of the chapter covers **six bugs found while writing this
guide** (2026-12-02). Each was first reproduced with a throwaway test,
then fixed test-first: a regression test was written, watched to fail for
the right reason, and then made to pass. An honest "here is a bug I found
in my own code, here is the proof, here is the fix, here is the test that
guards it" is one of the strongest answers you can give.

## ELI10

A bug is like a squeaky stair. You don't just put a rug on it. You find
*which* board squeaks, *why* (a loose nail), fix the nail, and then put a
little sign on that stair that says "check this nail" so whoever works on
the house later checks it too. The sign is a **test**.

## ELI-Fresher: the fixed stories

### 1. Pressing `s` on a host did nothing (`c98ec73`)

- **Symptom:** in History, `s` should toggle the selected host in or out
  of scope. The Scope column badge never changed.
- **Root cause:** `flow.Host` for HTTPS flows came from the CONNECT line
  and kept the port (`hackerone.com:443`). The toggle created a literal
  host rule `hackerone.com:443`, but the matcher compares against
  `url.Hostname()`, which strips the port (`hackerone.com`). The rule
  could never match.
- **Fix:** strip the port with `net.SplitHostPort` everywhere a host
  becomes a rule or is looked up (toggle, import, import-all,
  `HostStatus`, `RemoveHostRules`).
- **Guard:** the toggle test now uses `toggle.example.com:443`.
- **Lesson:** normalise at the boundary. A "host" in one module and a
  "hostname" in another are different types wearing the same `string`.

### 2. Toggle worked once, then never came back (`906eb30`)

- **Symptom:** `s` moved a host *out* of scope, but pressing it again
  did not bring it back.
- **Root cause:** each press **added** a rule without removing the old
  one. After two presses there were `include` and `exclude` rules for the
  same host at the same priority, and the matcher's tie-break says
  **exclude wins** (a deliberate safety rule). The host was stuck out.
- **A second trap in the fix:** you must read the current status
  **before** removing the old rules. Remove first, and the default `*`
  include shows through, so the toggle thinks the host is in scope and
  excludes it again.
- **Fix:** `RemoveHostRules(host)` then add exactly one rule, deciding
  direction from the status read beforehand.
- **Guard:** a test toggles three times back and forth and asserts no
  duplicate rules.
- **Lesson:** a toggle must be idempotent over state, not a log of
  actions.

### 3. Second recon run crashed: *send on closed channel* (`f6af54e`)

- **Symptom:** run recon once, fine; run it on another target, the
  program panics.
- **Root cause:** the engine **closed** its progress channel at the end of
  a run, as if each run owned it. The channel belongs to the engine and
  lives across runs; the next run's first `progressCh <- update`
  panicked.
- **Fix:** do not close a channel you will send on again; the same commit
  also moved the recon run itself into a Cmd so typing in the target box
  never waits on the engine.
- **Guard:** `TestEngine_CanRunDifferentTargetsSequentially`,
  `TestAppReconTypingDoesNotBlock`.
- **Lesson:** a channel has one owner who closes it, and only when no
  more sends can happen. Shared long-lived channels and per-run lifecycles
  do not mix (see bug 2 in the second half for the sequel).

### 4. Split panes drifted out of alignment (`11e54b0`)

- **Symptom:** with two panes side by side, the right pane's border was
  pushed right and lines wrapped.
- **Root cause:** padding was computed with `len(line)`, which counts
  **bytes**. Colour escapes add bytes with zero width; box-drawing
  characters (`│ ─ ┌`) are 3 bytes but 1 column.
- **Fix:** measure with `lipgloss.Width` (display columns), clamp inner
  sizes to at least 1 (tiny terminals used to panic), and quit cleanly
  when the last pane is closed.
- **Lesson:** bytes, runes, grapheme clusters and display columns are four
  different lengths. Terminals care about the last one.

### 5. The rename would have broken every user's HTTPS (`7a4faa5`)

- **Symptom (caught before users hit it):** renaming Sentinel to
  Ouroboros moved the config directory, so a new CA would be generated,
  and every browser that trusted the old CA would show certificate errors
  on every site.
- **Fix:** on start, if `~/.config/sentinel/ca.pem` and its key exist,
  use them and copy them to the new directory.
- **Guard:** `TestLoadOrGenerateCA_MigratesLegacySentinelCA` (uses a
  temporary `HOME`).
- **Lesson:** user state includes things the user installed *elsewhere*
  because of you (a trust anchor in the OS store).

### 6. Binary responses scrambled the terminal (`e6378d3`)

- **Symptom:** opening an image or gzip response in Detail filled the
  screen with garbage and broke the layout.
- **Root cause:** raw response bytes, including control characters and
  escape sequences, were written straight into the terminal.
- **Fix:** decompress gzip for display, cap at 4 KB, detect binary and
  show a hex dump, reject invalid UTF-8, replace control characters with
  `·`.
- **Related:** the same commit wrote down the rule for the proxy: never
  log to stdout/stderr while the UI runs (it corrupts the alternate
  screen); TLS handshake failures are reported as data, a failed flow with
  a fault classification and an install hint. (`main.go` still breaks the
  rule in two places; see the table at the end of this chapter.)
- **Lesson:** anything from the network is hostile input to your
  *terminal*, not just to your parser.

### 7. Every intercepted request opened a new split (`e6378d3`)

- **Symptom:** with intercept on, a page load with 30 requests opened 30
  panes.
- **Fix:** an Intercept Queue pane (opened once, automatically) and a
  floating editor overlay for the selected flow.
- **Lesson:** design for the burst, not the single event.

### 8. "Scope everything" vs "scope nothing" (`d4b1fe3` and back)

Not a crash, a product bug in both directions. Starting with `*` in scope
decrypted and stored all background browser traffic; starting empty made
the first experience an empty History. The project went empty-by-default
with the filter on, then back to `*` with the filter off. Have a view:
I would ship empty scope **plus** an onboarding prompt ("which domain are
you testing?") and keep the filter off, so safety and visibility do not
fight.

### 9. `go install` did not work (`cd088f3`)

- **Symptom:** `go install github.com/TsaH0/ouroboros/cmd/ouroboros@latest`
  failed.
- **Root cause:** `go.mod` said `module ouroboros`. The module path must
  match the repository path for the Go proxy to resolve it.
- **Fix:** `module github.com/TsaH0/ouroboros` and rewrite every import.

### 10. Two panes with the same ID (`44f720f`)

- **Problem:** the workspace finds, focuses and closes panes **by ID**,
  and every History view called itself `"history"`. After `Ctrl+w s`
  there were two panes the workspace could not tell apart: `FocusPane`,
  `CloseFocused` and `replaceLeaf` all match the first pane with that ID.
- **Fix:** `nextViewID(prefix)` adds a counter (`history-2`,
  `repeater-3`, ...), used for every pane the app creates.
- **Guard:** `TestWorkspaceSplitKeyProducesUniquePane` asserts the two
  panes after a split have different IDs.
- **Lesson:** if a container addresses children by key, the key must be
  unique by construction, not by convention.

## ELI-Professional: six bugs found while writing this guide (fixed)

All six were reproduced on 2026-12-02 with probe tests and then fixed with
regression tests (115 tests at that point, 135 after the MCP server; `go vet`, `go test` and `go test -race`
all pass). Two of them (1 and 2) were **regressions from one commit**,
`47cff31` ("workspace and pane manager milestone", 2026-08-07). That
refactor moved screens from "the app holds one sub-model per mode" to "the
workspace holds panes", and in doing so dropped two message handlers that
the tests did not cover. That is the story to tell: *the tests covered key
routing thoroughly and result delivery not at all, so a refactor that
broke result delivery passed every test.* The fix for both came with tests
of exactly that missing kind: inject the result message, assert it
reaches the screen.

### Bug 1: Repeater never showed the response

- **Symptom:** in Repeater, press `s`: the request was sent (visible in
  the target's logs) but the response area stayed empty. Sending to an
  out-of-scope host did nothing at all, with no prompt.
- **Root cause:** before `47cff31`, `AppModel.Update` handled
  `repeaterResultMsg` with `setRepeaterResponse(m.repeater, ...)` and
  `repeaterScopeBlockMsg` with `m.repeater.scopeBlocked = true`. The
  refactor replaced both with "forward to the workspace", but
  `RepeaterModel.Update` had no case for either message, and a Repeater
  opened from History is a **floating overlay**, which the workspace
  broadcast never reaches anyway.
- **Fix:**
  - `RepeaterModel.Update` handles both messages.
  - Messages carry an **origin** (the sending view's ID). The
    `repeaterView` adapter stamps it on every outgoing send, and each
    view ignores results addressed to another one, so two open Repeaters
    can never show each other's responses.
  - `AppModel.deliverToRepeaters` sends results to the floating
    Repeater *and* to the panes.
  - `y` on the out-of-scope prompt now sends with `override: true`, which
    the app routes to `ReplayOverride` (until then that method had no
    caller, so confirming did nothing).
  - Because responses are now actually drawn, the body goes through the
    same `renderBody` as Detail (gzip, binary → hex, 4 KB cap, control
    characters replaced) and header values through `sanitizeForTUI`. A
    response containing `ESC[2J` can no longer clear your screen.
- **Guards** (`internal/tui/repeater_result_test.go`):
  `TestRepeaterPaneShowsReplayResponse`,
  `TestRepeaterPaneIgnoresAnotherRepeatersResponse`,
  `TestRepeaterSendIsStampedWithItsOrigin`,
  `TestAppDeliversReplayResultToFloatingRepeater`,
  `TestRepeaterOutOfScopeAsksThenConfirmedSendOverrides`,
  `TestAppConfirmedOutOfScopeSendUsesReplayOverride`,
  `TestRepeaterResponseBodyIsSanitized`.

### Bug 2: the fourth recon run in a session hung forever

- **Symptom:** recon worked three times; the fourth new target spun
  forever.
- **Proof:** an engine with five fake providers and a consumer that read
  exactly one progress update: runs 1–3 finished with 9, 19, 29 updates
  buffered; run 4 blocked with the buffer full at 32/32.
- **Root cause:** the UI reads progress with a Cmd that returns **one**
  update and must be issued again after each update. It was until
  `47cff31`, which replaced the handler with "forward to the workspace".
  Each run sends 2 updates per provider (10 with 5 providers) into a
  32-slot channel, so the fourth run filled it, the provider goroutines
  blocked on send, and `wg.Wait()` never returned.
- **Fix, two layers:**
  1. The UI re-arms `waitForReconProgress` after every update.
  2. The engine sends progress **without blocking**
     (`select { case ch <- u: default: }` in `Engine.emit`). Progress is
     advisory; dropping an update is acceptable, stalling the pipeline is
     not. Even with no reader at all, runs now complete.
- **Guards:** `TestAppKeepsListeningForReconProgress` (tui) and
  `TestEngine_ProgressNeverBlocksRuns` (six runs, no reader).
- **Still worth improving:** a per-run progress channel closed at the end
  of the run would remove the shared channel entirely.

### Bug 3: editing a plain-HTTP request body broke it

- **Symptom:** intercept a plain-HTTP POST, change the body length,
  forward: the browser got `502 upstream request failed`, and the flow
  error said `http: ContentLength=5 with Body length 25`.
- **Root cause:** `outReq.ContentLength = r.ContentLength` kept the
  client's original length while the body was the edited one; Go's
  transport refuses the mismatch. The MITM path used `len(reqBody)` and was
  correct, so the two copies of "build the upstream request" had diverged.
- **Fix:** build the request with `bytes.NewReader(reqBody)`, which sets
  `ContentLength` from the bytes actually sent (and drops a needless
  `string` copy).
- **Guard:** `TestInterceptForwardWithEditedBodyOfDifferentLength`.

### Bug 4: data race on the intercept switch

- **Symptom:** none visible; undefined behaviour under the Go memory model
  (an interface is two words, so a torn read can crash).
- **Root cause:** `SetInterceptService` assigned a plain field from the UI
  goroutine while every request goroutine read it.
- **Fix:** the service lives in an `atomic.Pointer[interceptHolder]`
  (a one-field struct, because an interface value cannot be stored in
  `atomic.Pointer` directly); requests call `shouldIntercept`, which does
  one atomic `Load`. Same pattern as the scope matcher.
- **Guard:** `TestSetInterceptServiceDuringTraffic` toggles the service
  200 times during 20 requests. Under `go test -race` it reported the race
  before the fix and is clean after. (Under plain `go test` it passes
  either way; it is a race-detector test, which is why `make test-race`
  matters.)

### Bug 5: `--install-skill` installed a broken skill

- **Symptom:** an agent following the installed `SKILL.md` ran
  `.../ouroboros-advisor/scripts/query.sh` and got "No such file".
- **Root cause:** the embedded asset was `internal/skill/assets/query.sh`
  (flat), while the repo's `skills/ouroboros-advisor/scripts/query.sh`,
  the README and `SKILL.md` all use `scripts/`. Two copies of the same
  files drifted in layout.
- **Fix:** the asset moved to `internal/skill/assets/scripts/query.sh`;
  the installer keeps relative paths and still marks `query.sh` 0700.
- **Guards:** `TestInstallPlacesQueryScriptUnderScripts`, and
  `TestInstalledSkillMatchesRepositorySkill`, which installs to a temp
  directory and compares every file, path and byte with
  `skills/ouroboros-advisor/`. The two copies can no longer drift without
  a failing test.

### Bug 6: the in-memory store listed a flow twice

- **Symptom:** with `--memory`, an intercepted (or failed-then-finalised)
  request appeared twice in History.
- **Root cause:** `MemoryStore.SaveFlow` appended on every call, while
  SQLite upserts.
- **Fix:** replace in place when the ID exists (keeping its position),
  append otherwise.
- **Guard:** `TestMemoryStore_SaveFlowTwiceReplaces`. The general cure,
  not done yet, is a contract test that runs the same assertions against
  both `Store` implementations.

### Found while fixing, fixed in round 2

- **Sending from a Repeater on a paused flow closed the wrong pane.** This
  is now fixed, along with the rest of its class (round 2 below).

## ELI-Professional: TUI bugs, round 2 (2026-12-02, fixed)

These were found by reading every key path in `internal/tui` and
`internal/workspace`. Each one was reproduced by a failing test first
(`internal/tui/editing_bugs_test.go`, `internal/workspace/workspace_test.go`,
`internal/proxy/intercept_command_test.go`, `cmd/ouroboros/main_test.go`),
then fixed.

### 1. Insert mode treated letters as commands
- **Symptom:**
  - In the Repeater, typing `https` sent the request at the `s`, and `j`
    or `k` jumped to another field.
  - In the intercept editor, typing `/admin/delete` **dropped the paused
    request** at the `d`, and `f` forwarded it.
- **Cause:** the insert-mode key maps included printable keys (`s`, `j`,
  `k`, `f`, `d`), and these were matched before the key reached the text
  field.
- **Fix:** in insert mode, only non-printable keys are commands:
  - `esc`: back to normal mode
  - `tab` / `shift+tab`: move between fields
  - `f5` / `ctrl+j`: send or forward with the edits
- **Guard:** `TestRepeaterInsertModeTypesCommandLetters`,
  `TestDetailInsertModeTypesCommandLetters`.

### 2. The floating editor closed while you typed
- **Symptom:** typing `q` (as in `?q=`) or pressing `esc` to leave insert
  mode closed the overlay, and the edits were lost.
- **Cause:** `handleFloatingKey` caught `esc`/`q` before the view did,
  and closed the overlay whenever the view returned no command. Typing
  usually returns no command.
- **Fix:** if the floating view `IsEditing()`, it gets every key.
- **Guard:** `TestFloatingDetailStaysOpenWhileTyping`,
  `TestFloatingRepeaterStaysOpenWhileTyping`.

### 3. Global shortcuts fired while typing in a detail pane
- **Cause:** `detailView.IsEditing()` always returned `false`, so `4`,
  `5`, `i`, `N`, `P`, `I` and `:` opened views or toggled intercept
  mid-word.
- **Fix:** it now returns `DetailModel.editing`.
- **Guard:** `TestDetailPaneInInsertModeSuppressesGlobalKeys`.

### 4. Closing the wrong view after forward or drop
- **Symptom:**
  - Forward/Drop found the detail pane for the flow, then called
    `CloseFocused()`, which closes whichever pane has focus.
  - Sending from a Repeater on a paused flow did the same, and left the
    flow in the Intercept queue.
- **Fix:** a new `workspace.Manager.ClosePane(id)`.
  - `AppModel.finishInterceptedFlow` removes the flow from the queue and
    closes every detail view of it, floating or in a pane.
  - `closeView(origin)` closes the exact Repeater that sent the request.
  - If closing empties the workspace, History reopens.
  - The app now depends on a small `interceptController` interface
    instead of `*proxy.Proxy`, so tests can simulate a paused flow.
- **Guard:** `TestRepeaterForwardOfPausedFlowClosesOnlyThatRepeater`,
  `TestRepeaterPaneForwardOfPausedFlowClosesThatPane`,
  `TestForwardAndDropCloseTheMatchingDetailPane`.

### 5. Closing a nested pane deleted its sibling
- **Symptom:** with a layout of `p1 | (p2 / p3)`, closing `p3` also
  removed `p2`.
- **Cause:** `removeLeaf` asked "is the target *anywhere* in my left
  subtree?" and, if so, replaced the whole split with the right child.
- **Fix:** collapse a split only when the target is a **direct leaf
  child**; otherwise recurse.
- **Guard:** `TestManager_CloseNestedPaneKeepsSibling`,
  `TestManager_ClosePaneByID`.

### 6. A second forward or drop froze the UI
- **Cause:** each paused flow has a decision channel with room for one
  result. A second decision for the same flow did a blocking send on the
  UI goroutine, and nothing would ever read it.
- **Fix:** `Proxy.decide` sends without blocking. The first decision
  wins.
- **Guard:** `TestInterceptCommandsNeverBlockTheCaller`.

### 7. Terminal escape injection outside bodies
- **Symptom:**
  - The detail view printed the method, URL, version, headers and error
    text raw, so a response header could clear the screen, retitle the
    window or write the clipboard (OSC 52).
  - `sanitizeForTUI` also let CR and C1 controls through. U+009B is an
    8-bit CSI in some terminals.
- **Fix:**
  - Every network field goes through `sanitizeForTUI`.
  - CRLF becomes LF, and a lone CR becomes `·`.
  - C1 controls are replaced.
  - Repeater errors are sanitised too.
- **Guard:** `TestDetailSanitizesEveryNetworkField`,
  `TestSanitizeForTUIStripsC1AndCarriageReturn`.

### 8. A gzip bomb in the preview
- **Cause:** `tryGzip` inflated the whole body to show a 4 KB preview,
  so a few KB of gzip could allocate gigabytes.
- **Fix:** decompression stops at 64 KiB, and the preview says it was
  truncated.
- **Guard:** `TestGzipPreviewIsBounded` (64 MiB of zeros).

### 9. Headers reshuffled on every open
- **Cause:** Go randomises map iteration order.
- **Fix:** sort headers case-insensitively, in the detail view, both
  editors and the Repeater response.
- **Guard:** `TestHeadersRenderInSortedOrder`.

### 10. Logs drawn over the TUI, and a broken terminal on a busy port
- **Cause:**
  - The proxy bound its port inside a goroutine after the TUI started. A
    busy port called `log.Fatalf` on the alternate screen and exited with
    the terminal still in raw mode.
  - `http.Server` also logs connection errors to stderr by default.
- **Fix:**
  - `startProxy` binds first, so errors print on a normal terminal before
    the UI starts.
  - Server errors and any later `log` output go to
    `~/.config/ouroboros/ouroboros.log`.
- **Guard:** `TestStartProxyReportsBusyPortBeforeTheUIStarts`,
  `TestStartProxyServesAndLogsToTheGivenLogger`.

### Smaller issues worth knowing (not proven by a failing test)

| Issue | Why it matters |
|---|---|
| Proxy listens on `:8080`, README says `127.0.0.1:8080` | Open proxy on the LAN. |
| ~~`main.go` logs from the listener goroutine after the UI starts~~ (fixed, round 2 #10) | `log.Printf("proxy listening…")` can land on the alternate screen; worse, if the port is taken, `log.Fatalf` exits **without restoring the terminal** (raw mode, alternate screen). Bind the listener *before* `program.Run()` (`net.Listen`, then `server.Serve(ln)`) so the error is reported on a normal terminal. |
| A regex that fails to compile freezes scope silently | `rebuild` keeps the old matcher and every later change looks ignored. |
| `query.sh` builds SQL by string interpolation | With an LLM agent reading attacker-controlled traffic, prompt injection → SQL. **Fixed for the recommended path:** the MCP server binds every parameter, escapes `LIKE` wildcards and is `query_only` (chapter 13, `TestSearchFlowsIsInjectionSafe`). The script itself still interpolates. |
| Bodies fully buffered, no cap (`tryGzip` now capped, round 2 #8) | Memory blow-up on large downloads or gzip bombs; streaming responses break. |
| Edited MITM URL can switch to another host without a scope check | Intercept edits bypass scope. |
| Recon target starting with `-` | Becomes a tool option (argument injection). |
| `ListFlows` loads all bodies to draw a table | Slow start-up on big projects. |
