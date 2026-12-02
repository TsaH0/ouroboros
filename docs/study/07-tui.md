# 7. The terminal UI

## ELI10

The screen is like a whiteboard that gets wiped and redrawn every time
something happens. There is **one person** allowed to hold the marker. When
anything happens (you press a key, a new request arrives), a note is
dropped in that person's inbox. They read one note at a time, update their
memory, and redraw the whole board from memory. Nobody else ever writes on
the board, so it never gets scribbled on by two people at once.

The board can be cut into boxes (panes) like a comic strip, and a pop-up
card (the floating editor) can sit on top of everything.

## ELI-Fresher

### Bubble Tea's Elm architecture

Bubble Tea (Charm's Go TUI framework, v2 here) follows **The Elm
Architecture**:

```text
          ┌──────────── Msg (key, resize, paste, FlowCompleted, ...) ◄────────┐
          ▼                                                                    │
   Update(model, msg) → (model', Cmd)        Cmd = func() Msg, run in a goroutine
          │                                                                    │
          ▼                                                                    │
   View(model') → tea.View{Content: string, AltScreen: true}  ── rendered ─────┘
```

- **Model**: all UI state, in plain structs. Here `tui.AppModel`.
- **Msg**: any value. Key presses, window size, paste, and our own types
  (`msg.FlowCompleted`, `reconResultMsg`, ...).
- **Update**: a pure-ish function from (state, message) to new state plus
  an optional **Cmd**.
- **Cmd**: a function that does slow work (HTTP replay, run recon) on a
  goroutine Bubble Tea manages, and returns a Msg that is fed back into
  `Update`.
- **View**: renders a string from state. Bubble Tea diffs and paints it.

The rule that makes it safe: **only `Update` changes state, and it runs on
one goroutine.** Outside code never mutates the model; it calls
`program.Send(msg)`. That is how the proxy (hundreds of goroutines) feeds
the UI without locks.

### The screens

| Key | Pane | File |
|---|---|---|
| `0` | HTTP History (table; `enter` detail, `r` repeater, `s` toggle scope, `f` filter, `p` preset, `C` clear screen, `D` wipe DB) | `history.go` |
| `3` | Intercept Queue | `intercept.go` |
| `4` | Scope (presets on top, rules below; `a` add, `space` enable, `/` search, `n` new preset) | `scope.go` |
| `5` | Recon (target input, then Summary / Hosts / Endpoints / Tech / Vulns tabs) | `recon.go` |
| overlay | Flow detail / intercept editor | `detail.go` |
| overlay | Repeater | `repeater.go` |
| `:` | command bar (`:w`, `:e`, `:ls`, `:clear`, `:wipe`, `:q`) | `app.go` |
| `N` / `P` | new project / project picker | `app.go` |
| `Ctrl+w s/v/c/o/=` | split horizontal / vertical, close, only, equalise | `workspace/manager.go` |
| `Ctrl+h/j/k/l` | move focus between panes | same |

## ELI-Professional

### The workspace: a binary tree of panes

`internal/workspace` is a small, generic tiling window manager:

```go
type Layout struct {
    Kind   LayoutKind // Leaf | HSplit | VSplit | Grid
    Pane   *Pane      // leaves only
    Left, Right *Layout
    Weight float64    // share of the parent given to Left
}
```

- **Split**: find the leaf holding the focused pane and replace it with a
  split node whose children are the old leaf and a new leaf (weight 0.5).
- **Close**: remove the leaf and replace its parent with the sibling.
  Closing the last pane sets the layout to `nil` and emits
  `AllClosedMsg`, and the app quits (`11e54b0`).
- **Resize**: recursive; each split gives `Weight` of its size to `Left`.
  The workspace reserves 2 rows for the help bar and status bar.
- **Mouse**: routed to the pane under the pointer (`paneAt`), not
  broadcast; broadcasting made scrolling one pane scroll all of them
  (`e6378d3`).

Panes hold a `workspace.View`, an interface every screen implements:
`ID, Title, Init, Update, View, Focus, Blur, Resize, HelpText, IsEditing`.
The screens themselves (`ReconModel`, `RepeaterModel`, ...) are value-type
Bubble Tea models; thin **adapter** types in `adapters.go`
(`reconView`, `repeaterView`, `scopeView`, `detailView`) embed a pointer
to them and satisfy the interface. That is the Adapter pattern, used so
the generic workspace never imports the `tui` package.

Pane IDs must be unique: an early version gave every History pane the ID
`"history"`, so a split created two panes the workspace could not tell
apart. `AppModel.nextViewID(prefix)` now appends a counter
(`TestWorkspaceSplitKeyProducesUniquePane`).

### Key routing: a priority chain

All key presses arrive at `AppModel.Update`. The order decides who wins:

```text
1. Ctrl+C                      → quit, always
2. wipe confirmation open      → y / n only
3. floating overlay open       → overlay gets the key (esc/q close it)
4. project picker / new-project prompt
5. command mode (after ':')    → command input
6. ':'                         → enter command mode, unless the pane is editing
7. global keys 0 3 4 5 i N P I → unless focused.View.IsEditing()
8. History-only keys            (q enter r s f p C D)
9. Intercept-queue-only keys    (enter f d C q)
10. workspace (Ctrl+w prefix, Ctrl+h/j/k/l), else the focused pane
```

`IsEditing()` is the important trick. When a text input has focus (the
Recon target box, the Scope wizard, a Repeater field in insert mode),
digits and letters must be typed, not interpreted as "open History". Each
view reports whether it is capturing text, and global shortcuts step
aside (`TestReconEditingSuppressesGlobalKeys`). Modal editing (vim-like
normal/insert in Repeater and the intercept editor) exists for the same
reason: in normal mode `j`/`k` navigate; in insert mode they type.

### Messages fan out

Non-key messages that every pane may care about (`FlowCompleted`,
`ScopePresetChangedMsg`, `recon.ProgressUpdate`, results) are passed by
the app to `workspace.Manager.Update`, which **dispatches to all panes**
and batches their Cmds. Two History panes therefore both receive each new
flow. Floating overlays are *not* panes and do not receive these
broadcasts, which matters: replay results must be delivered to the
overlay explicitly (`deliverToRepeaters`; see the Repeater bug, chapter
10).

### The floating overlay

Detail and Repeater open as a centered modal (84 % × 86 % of the screen)
instead of a new split, to stop panes piling up (`e6378d3`). Bubble Tea
renders one string, so "overlay" is done by hand: render the base
screen, render the box with `lipgloss.Place` (centered with blank
padding), then merge line by line, taking the overlay line when it is not
blank. Simple, and it means the base is hidden on rows the box covers
(no transparency, no dimming).

### Measuring width correctly

Terminal width is not byte length and not rune count:

- ANSI colour escapes take bytes but no columns.
- Box-drawing characters (`│ ─ ┌`) are 3 bytes in UTF-8 but 1 column.
- CJK and many emoji are 2 columns.

An early version used `len()` to pad panes; borders drifted right and
split panes misaligned. The fix (`11e54b0`) uses `lipgloss.Width`, which
strips escapes and uses display widths (Unicode East Asian Width via
`uniseg`/`displaywidth`). The pane renderer also clamps inner sizes to at
least 1 to avoid panics on tiny terminals.

### Rendering untrusted bytes safely

Every body shown in Detail comes from the network, so it is **hostile
input to your terminal**. Raw control bytes can move the cursor, change
colours, clear the screen, or (with some terminals' escape sequences)
set the window title or write to the clipboard. `renderBody` /
`renderBodyInner` (`detail.go`, `e6378d3`):

1. If `Content-Encoding` contains `gzip`, try to decompress (display only).
2. Truncate to a **4 KB preview**.
3. If it looks binary (a NUL byte, `0xFF`/`0xFE`, or more than 10 % control
   bytes in the first 512), show a **hex dump** with an ASCII column,
   capped at about 3 KB of output.
4. If it is not valid UTF-8, also hex-dump it.
5. Otherwise replace every control character except tab/LF/CR, and DEL,
   with `·` (`sanitizeForTUI`).

Gaps to know:

- **Headers are not sanitised.** Header values are printed raw in Detail;
  Go's parser rejects most control characters in headers, but upstream
  responses can still carry odd bytes.
- Repeater responses used to be written raw (`string(resp.Body)`); they
  were never actually displayed until chapter 10's bug 1 was fixed, and
  that fix routes them through `renderBody` and `sanitizeForTUI` too
  (`TestRepeaterResponseBodyIsSanitized`).
- **gzip bomb:** `tryGzip` uses `io.ReadAll` with no cap; a 10 MB
  compressed body can expand to gigabytes when you open it.
  `io.LimitReader` fixes it.
- `br` (Brotli) and `deflate` responses show as binary.

### Paste

Terminals with bracketed paste deliver a paste as one `tea.PasteMsg`
instead of many key presses. Each focused input must forward that message
explicitly; before `cd088f3` the scope/detail/repeater inputs ignored it
and `Ctrl+Shift+V` did nothing. The app routes paste to the overlay, the
new-project prompt, the command bar, or the workspace, in that order.

### Things to be honest about

- `app.go` is 1,337 lines: key handling, overlay rendering, project
  management and command parsing in one type. Splitting it (a router, a
  project controller, an overlay component) is the obvious refactor.
- The overlay rendering code exists twice (`renderFloatingOverlay` and
  inline in `View`); only the inline one is used.
- `synthetic.go` (fake flows for demos) and the `llm.go` placeholder are
  dead code.
- The status bar clock (`time.Now()` in `View`) only updates when a
  message arrives, since there is no tick.
