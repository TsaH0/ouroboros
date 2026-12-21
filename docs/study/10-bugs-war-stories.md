# 10. Bugs we hit (war stories)

"Tell me about a hard bug" is a favorite interview question. Every story here
has the same shape: **symptom → cause → fix → guard → lesson.** Learn three or
four well enough to tell them in two minutes.

Good choices to start with:

- [The memory limit that cut off uploads](#1-the-memory-limit-that-cut-off-the-payload-930a5c3): a fix that caused a worse bug
- [The Repeater that never showed a response](#bug-1-the-repeater-never-showed-the-response): what a refactoring can break
- [The data race nobody saw](#bug-4-a-data-race-on-the-intercept-switch): what "race-free" tests prove
- [Live streams that never arrived](#1-live-streams-never-reached-the-browser): a correct program that is useless for one kind of traffic

## Easy

A bug is like a squeaky stair. You don't put a rug over it. You find *which*
board squeaks and *why*, fix the loose nail, and leave a little sign there:
"check this nail". Whoever works on the house later will check it too. The sign
is a **test**.

## Medium

### Stories from the first weeks

#### 1. Pressing `s` on a host did nothing (`c98ec73`)

- **Symptom:** `s` in History should put a host in or out of scope. Nothing
  happened.
- **Cause:** HTTPS flows took their host from the CONNECT line, port included:
  `hackerone.com:443`. The toggle made a rule for that text, but the matcher
  compares host names without a port. The rule could never match.
- **Fix:** remove the port wherever a host becomes a rule.
- **Guard:** the toggle test uses `toggle.example.com:443`.
- **Lesson:** clean up values where they enter. A "host" in one place and a
  "host name" in another are different things that share the type `string`.

#### 2. Pressing `s` twice left the host stuck (`906eb30`)

- **Symptom:** `s` took a host out of scope, but a second press didn't bring it
  back.
- **Cause:** every press **added** a rule. After two presses there was an
  include and an exclude rule with the same priority, and exclude wins ties.
- **A trap in the fix:** read the current status *before* removing the old
  rules. Afterwards the default `*` rule shows through, and the toggle draws
  the wrong conclusion.
- **Fix:** remove the old rules for the host, then add exactly one.
- **Lesson:** a toggle must set a state, not keep a list of actions.

#### 3. The second Recon run crashed (`f6af54e`)

- **Symptom:** the first run worked. The second crashed with *send on closed
  channel*.
- **Cause:** each run closed the progress channel at its end. But the channel
  belonged to the engine and was needed again.
- **Fix:** don't close a channel that will be used again.
- **Guard:** `TestEngine_CanRunDifferentTargetsSequentially`.
- **Lesson:** a channel has one owner. Only the owner closes it, and only when
  nobody will send again.

#### 4. Panes drifted out of line (`11e54b0`)

- **Symptom:** with two panes side by side, the right border was crooked.
- **Cause:** padding was computed with `len()`, which counts bytes. The
  character `│` has three bytes but takes one column. Color codes take none.
- **Fix:** measure with `lipgloss.Width`.
- **Lesson:** bytes, characters and screen columns are different lengths.

#### 5. A rename that would have broken HTTPS (`7a4faa5`)

- **Symptom:** none, because it was noticed in time. Renaming Sentinel to
  Ouroboros moved the configuration directory. A new CA would have been
  created, and every browser would have rejected every site.
- **Fix:** use the old CA if it exists, and copy it over.
- **Guard:** `TestLoadOrGenerateCA_MigratesLegacySentinelCA`.
- **Lesson:** user data includes what people installed *elsewhere* because of
  your program.

#### 6. Images scrambled the terminal (`e6378d3`)

- **Symptom:** opening an image filled the screen with garbage.
- **Cause:** raw response bytes were written straight to the terminal, which
  obeyed the control sequences among them.
- **Fix:** show binary data as a hex dump and replace control characters.
- **Lesson:** data from the network is a danger to your *terminal*, not only to
  your parser.

#### 7. Thirty requests opened thirty panes (`e6378d3`)

- **Symptom:** with interception on, loading one page split the screen into
  dozens of panes.
- **Fix:** one queue for all paused messages, and a floating editor.
- **Lesson:** design for the burst, not for the single event.

#### 8. Everything in scope, or nothing? (`d4b1fe3` and back)

Not a crash but a product decision, made twice. With everything in scope,
Ouroboros recorded all background traffic of the browser. With nothing in
scope, new users saw an empty screen. The project returned to "everything". A
good opinion to have: start with nothing in scope, but *ask* on first start
which host you want to test.

#### 9. `go install` failed (`cd088f3`)

- **Cause:** `go.mod` named the module `ouroboros`. The name must be the path
  of the repository, or Go cannot find it.
- **Fix:** use `github.com/TsaH0/ouroboros` and adjust every import.

#### 10. Two panes with one name (`44f720f`)

- **Cause:** panes are found by ID, and every History pane was called
  `"history"`. Commands hit the first one, not the right one.
- **Fix:** number the IDs.
- **Guard:** `TestWorkspaceSplitKeyProducesUniquePane`.
- **Lesson:** if things are found by key, make keys unique by construction, not
  by agreement.

## In depth

### Round 1: six bugs found while writing this guide

Explaining code line by line is a good way to find bugs. These six turned up on
2026-12-02 while this guide was being written. Each was first proven with a
failing test, then fixed (`dbda867`).

Bugs 1 and 2 came from the same commit, `47cff31`, which introduced the pane
manager. It moved the screens to a new structure and lost two message handlers.
The tests covered key presses thoroughly and the arrival of results not at all,
so they all still passed.

#### Bug 1: the Repeater never showed the response

- **Symptom:** the request was sent, but the response area stayed empty. For a
  host outside the scope, nothing happened at all.
- **Cause:** the refactoring replaced two handlers with "pass it on to the
  panes". But the Repeater didn't know these messages, and as a floating window
  it isn't a pane anyway.
- **Fix:** the Repeater handles both messages. Results carry the ID of the view
  that sent the request, and the app delivers them to floating windows too.
- **Guard:** seven tests in `internal/tui/repeater_result_test.go`, among them
  `TestAppDeliversReplayResultToFloatingRepeater`.
- **Lesson:** test that a result *arrives*, not only that an action starts.

#### Bug 2: the fourth Recon run hung forever

- **Symptom:** three runs worked. The fourth never finished.
- **Cause:** the UI must ask for each progress update again. After the
  refactoring it asked only once. Every run left about ten unread updates in a
  channel with 32 places. In the fourth run the channel was full, and the
  providers waited forever.
- **Fix, twice:** the UI asks again after each update, and the engine skips an
  update when the channel is full.
- **Guard:** `TestAppKeepsListeningForReconProgress`,
  `TestEngine_ProgressNeverBlocksRuns`.
- **Lesson:** information that is nice to have must never block real work.

#### Bug 3: editing a request body broke the request

- **Symptom:** after changing the length of a body, the browser got a 502.
- **Cause:** the new request kept the `Content-Length` of the original. The
  code for HTTPS did it correctly; the copy for HTTP did not.
- **Fix:** take the length from the bytes that are sent. Later, both copies
  became one pipeline.
- **Guard:** `TestInterceptForwardWithEditedBodyOfDifferentLength`.
- **Lesson:** two copies of the same logic will drift apart.

#### Bug 4: a data race on the intercept switch

- **Symptom:** none that anyone saw.
- **Cause:** the UI replaced an ordinary field while request goroutines read
  it.
- **Fix:** an `atomic.Pointer`.
- **Guard:** `TestSetInterceptServiceDuringTraffic`. It switches 200 times
  during 20 requests, and reported the race before the fix.
- **Lesson:** the race detector finds only what the tests actually do at the
  same time.

#### Bug 5: the installed skill was broken

- **Symptom:** agents followed the instructions and got "No such file".
- **Cause:** the skill exists twice, and in one copy the script was in another
  directory.
- **Guard:** `TestInstalledSkillMatchesRepositorySkill` compares both copies
  byte by byte.
- **Lesson:** if you can't avoid a copy, test that it is equal.

#### Bug 6: `--memory` listed flows twice

- **Cause:** the memory store appended on every save, while SQLite replaced.
- **Guard:** `TestMemoryStore_SaveFlowTwiceReplaces`.
- **Lesson:** two implementations of one interface need the same tests.

### Round 2: the UI (2026-12-02)

These came from reading every path a key press can take.

| Bug | Cause | Guard |
|---|---|---|
| Typing `/admin/delete` in the editor **dropped the paused request** at the `d` | Letters were commands even in insert mode | `TestDetailInsertModeTypesCommandLetters` |
| Typing `q` closed the editor and lost the edits | The app looked at keys before the editor did | `TestFloatingDetailStaysOpenWhileTyping` |
| Shortcuts fired while typing in a detail pane | `IsEditing()` always returned false | `TestDetailPaneInInsertModeSuppressesGlobalKeys` |
| Forwarding closed the wrong pane | It closed the *focused* pane instead of the right one | `TestForwardAndDropCloseTheMatchingDetailPane` |
| Closing a nested pane removed its neighbor | The tree code replaced too large a branch | `TestManager_CloseNestedPaneKeepsSibling` |
| A second decision froze the UI | It waited on a channel nobody would read | `TestInterceptCommandsNeverBlockTheCaller` |
| A response *header* could control the terminal | Only bodies were cleaned | `TestDetailSanitizesEveryNetworkField` |
| A tiny gzip body could use gigabytes | The preview unpacked everything | `TestGzipPreviewIsBounded` |
| Headers changed order on every look | Go's map order is random | `TestHeadersRenderInSortedOrder` |
| A busy port left the terminal unusable | The port was opened after the UI had started | `TestStartProxyReportsBusyPortBeforeTheUIStarts` |

### Round 3: reviewing the overhaul (2026-12-02)

Seven commits (`b78a16c` to `6a64296`) were written outside this repository and
delivered as a zip file. They were reviewed one by one. Most fixed real
problems. One introduced a worse one.

#### 1. The memory limit that cut off the payload (`930a5c3`)

- **Symptom:** none in the tests. But a 12 MiB upload reached the server as
  exactly 10 MiB.
- **How it was found:** in review. A function returned the value `truncated`,
  and every caller ignored it.
- **Cause:** one variable had two jobs: the copy for History, and the bytes to
  send. Limiting one limited both.
- **Fix:** separate them. `captured` is the copy, `forwardBody` is what gets
  sent.
- **Guard:** `TestHTTPProxyForwardsBodiesLargerThanCaptureLimit` and its HTTPS
  twin. They set the limit to 16 bytes, so a 100-byte body is already "huge".
- **Lesson:** *a limit on what you observe must never become a limit on what you
  deliver.* And test limits with tiny limits, not with huge data.

#### 2. Tunnels that never closed (`b78a16c`)

- **Cause:** each side of a blind tunnel waited for the other to finish.
- **Fix:** pass on the end of one direction with a half-close.
- **Guard:** `TestBufferedConnKeepsHalfClose` covers the connection wrapper.
  The whole tunnel has no test of its own.

#### 3. One edit redirected a whole connection (`b78a16c`)

- **Cause:** an edited host was stored in a variable of the *connection*. All
  later requests on it went to the edited host.
- **Fix:** the target now belongs to the single request.

#### 4. Smaller fixes

- The certificate cache grew without limit (`TestCertCacheBoundedAndCAScoped`).
- Paused requests blocked the shutdown
  (`TestProxyCloseUnblocksPendingIntercept`).
- Without a scope, CONNECT crashed (`TestHandleConnectNilScopeDoesNotPanic`).
- The Repeater ignored an edited `Host` header
  (`TestHTTPService_Replay_HostOverrideAndNoRedirect`).

#### 5. Check, then act (`930a5c3`)

- **Cause:** the Recon cache noticed an expired entry under one lock and deleted
  it under another. A fresh entry stored in between was lost.
- **Fix:** check again under the second lock.

### Round 4: a hunt through the whole program (2026-12-21)

After a large extension (`4846a40`), every part was tested against real traffic
and reviewed for the question "is this true for *all* traffic?" The fixes are in
`043b222` and `b6057a1`.

#### 1. Live streams never reached the browser

- **Symptom:** pages with live updates stayed empty as long as the proxy was in
  use.
- **Cause:** every response was read to its end before it was passed on. A
  server-sent event stream has no end.
- **Fix:** recognize such responses and relay each piece as it arrives.
- **Guard:** `TestEventStreamReachesTheClientWhileOpen`. The server in this
  test keeps the stream open until the client has received the first event.
- **Lesson:** "works" depends on the traffic you tried. List the kinds that
  exist, not the ones you happen to use.

#### 2. The proxy changed the requests it was meant to observe

- **Symptom:** servers saw a `User-Agent` the client had never sent, and a
  special `Host` header was lost.
- **Cause:** Go's HTTP client fills in what is missing. That is helpful for a
  client and wrong for a proxy.
- **Fix:** `upstreamHeaders` sends what the client wrote. One change is
  deliberate: Brotli is removed from `Accept-Encoding`, because Ouroboros
  can't decode it.
- **Guard:** `TestRequestReachesUpstreamUnchanged`.

#### 3. The scanner was blind to compressed pages

- **Symptom:** the scanner found almost nothing on real sites, but passed all
  its tests.
- **Cause:** real servers compress their responses, and the checks searched the
  compressed bytes. The test data was never compressed.
- **Fix:** scanner, hooks, search and MCP tools all decode bodies through
  `internal/httpenc`.
- **Guard:** `TestResponseHooksSeeDecompressedBodies`,
  `TestCompressedBodiesAreReadable`.
- **Lesson:** test data that is simpler than reality hides bugs.

#### 4. Two answers to the same search

- **Symptom:** a filter found a flow while it was new, but not after a restart.
- **Cause:** live flows are matched in Go and stored ones in SQL. The two
  disagreed on upper and lower case, special characters and missing values.
- **Guard:** `TestRandomQueriesAgree` compares both on thousands of random
  queries.
- **Lesson:** if something is implemented twice, let the two versions check
  each other.

#### 5. An edit could leave the scope

- **Symptom:** by editing the URL of a paused request, you could send it to any
  host, without a question.
- **Fix:** `ResolveEditedURL`, used for edits by hand, for rules and for
  extensions.
- **Guard:** `TestInterceptEditCannotRetargetOutOfScope`,
  `TestHooksCannotLeaveTheScope`.
- **Lesson:** a rule must be checked where the action happens, on every path
  that leads there.

#### 6. Wiped traffic was still in the file

- **Symptom:** after wiping, old tokens could still be read from the database
  file.
- **Cause:** SQLite marks deleted space as free but doesn't erase it. The
  write-ahead log held another copy.
- **Fix:** `VACUUM`, then empty the log.
- **Guard:** `TestClearedTrafficLeavesTheFile` searches the file for the secret.

#### 7. The parser that never matched

- **Symptom:** Recon never reported a known vulnerability.
- **Cause:** the code expected `searchsploit` to use different names in its JSON
  than it really does. The test used the same wrong names.
- **Fix:** read the real names, and test with real output.
- **Lesson:** a made-up example of someone else's format proves only that you
  agree with yourself.

#### 8. The rest

| Bug | Guard |
|---|---|
| An invalid scope rule froze the scope silently | `TestInvalidRegexIsRejectedAndScopeKeepsWorking` |
| A damaged CA was silently replaced | `TestDamagedCAIsNotReplaced` |
| A request to the proxy's own address looped forever | `TestProxyDoesNotProxyToItself` |
| Broken-off uploads were forwarded as if complete | `TestIncompleteUploadIsNotForwarded` |
| Other users could read a new database | `TestDatabaseIsPrivateAndPathIsLiteral` |
| The proxy listened on every network interface by default | the default is now `127.0.0.1:8080`, with a warning for others |
| Recon results were never saved | `TestReconRunsArePersistedOncePerRun` |
| Opening History loaded every body into memory | `TestHistoryKeepsBodiesOutOfMemory` |

#### 9. Found while rewriting this guide

Explaining the code found bugs again:

- The scope pattern `*.shop.*` matched nothing, because everything after the
  leading `*.` was taken literally. An *exclude* rule like that protected
  nothing (`TestWildcardsAfterALeadingStarDot`).
- The body commands of the old agent script failed on every current database
  (`TestQueryScriptReadsTheCurrentSchema`).

### What the bugs have in common

1. **Most were hidden by tests that were too kind:** small bodies, uncompressed
   data, invented formats, one thing at a time.
2. **Copies drift apart:** two request paths, two skill directories, two search
   engines. Merge them, or compare them in a test.
3. **Silence is the worst error message.** Ignored return values and skipped
   rules cost more time than any crash.
