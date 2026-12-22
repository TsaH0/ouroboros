# 7. The terminal UI

## Easy

The screen is like a whiteboard that is wiped and redrawn whenever something
happens. **One person** holds the marker. When you press a key or a request
arrives, a note lands in that person's inbox. They read one note at a time,
update what they remember, and redraw the board from memory. Nobody else writes
on the board, so two people can never scribble over each other.

The board can be divided into boxes (panes), and a card can be pinned on top (a
floating window).

## Medium

### The Elm architecture

Bubble Tea, the UI library, uses a design known from the Elm language:

```text
Msg (a key, a finished flow, a timer)
  → Update(state, msg)  returns the new state and maybe a Cmd
  → View(state)         returns the screen as text

Cmd: slow work in its own goroutine; its result comes back as a Msg
```

The rule that makes this safe: **only `Update` changes the state, and it runs
on one goroutine.** The UI code therefore needs no locks.

Anything slow, such as sending a request or running Recon, must be a `Cmd`.
Otherwise the screen would freeze until it is done.

### How events reach the UI

The proxy publishes to `internal/bus`. `tui.Bridge` subscribes and passes every
event to the program with `p.Send`. It is the only place where the engine and
the UI meet. Its queue holds 8,192 events, enough for a burst while the screen
is being drawn.

### Workspaces

| Key | Workspace | Key | Workspace |
|---|---|---|---|
| `1` | Target | `6` | Decoder |
| `2` | Proxy history | `7` | Comparer |
| `3` | Repeater | `8` | Logger |
| `4` | Intercept | `9` | Scope |
| `5` | Issues | | |

Other tools open from the command palette (`Ctrl+P` or `:`): Fuzzer, Recon, Sequencer,
WebSockets, Match & Replace, options and extensions. Details and editors open
as a floating window.

### Where the code is

| File | Content |
|---|---|
| `app.go` | `AppModel`, the root, and its `Update` |
| `app_keys.go` | Who gets a key press |
| `app_commands.go` | Command palette and `:` commands |
| `app_panes.go` | Opening, finding and closing views |
| `app_intercept.go`, `app_projects.go`, `app_tools.go` | One topic each |
| `app_view.go` | Drawing |
| `history.go`, `detail.go`, `repeater.go`, … | One screen each |
| `httpfmt.go` | Showing requests, responses and hex dumps |

`app.go` used to have about 1,600 lines with everything in it. It was split by
topic, and each file is now small enough to read in one go.

## In depth

### The pane tree

`internal/workspace` is a small tiling window manager. The layout is a binary
tree: a leaf holds a pane, and an inner node divides its space between two
children.

- **Split:** replace the leaf with a node that holds the old and a new leaf.
- **Close:** replace the parent with the remaining child.
- **Resize:** pass each child its share, recursively.

A pane holds a `workspace.View`, an interface with methods such as `Update`,
`View`, `Resize` and `IsEditing`. Thin adapters connect the screens to it, so
the workspace package knows nothing about HTTP or proxies.

Pane IDs must be unique, because panes are found by ID. Every History pane was
once called `"history"`, and closing one could hit another. `nextViewID` now
adds a counter.

### Who gets a key press

`handleKey` asks in a fixed order:

```text
1. Ctrl+C                quits, always
2. the open overlay      help, confirmation, send-to menu, floating window,
                         project prompts, command palette
3. global keys           unless the pane is taking text
4. keys of History or Intercept
5. the pane itself       including the Ctrl+w commands
```

Two questions keep this predictable:

- **`IsEditing()`**: is this view taking text? Then letters and digits belong to
  it. Without this check, typing `404` into a search box would open panes.
- **`OwnsKey(k)`**: does the view use this key itself? In the Decoder, `i`
  means "edit the input", not "add to scope". Digits and `?` stay global, so
  you can always leave.

Editors work like Vim. In normal mode letters are commands; in insert mode they
are text. There, only keys that produce no text are commands, such as `Esc`,
`Tab` and `F5`.

### Messages go to every pane

Messages that are not key presses are passed to all panes, so two History panes
both receive a new flow. A floating window is not a pane and would miss them.
Results for the Repeater are therefore delivered explicitly
(`deliverToRepeaters`) and carry the ID of the sender, so one Repeater never
shows another's response.

### Width is not length

| Text | Bytes | Columns on screen |
|---|---|---|
| `a` | 1 | 1 |
| `│` | 3 | 1 |
| `漢` | 3 | 2 |
| a color code | several | 0 |

Padding was once computed with `len()`, and every line with a box character was
off. `lipgloss.Width` counts columns. Cutting text needs the same care: a cut
must not split a character or lose the code that resets the color.

### Everything from the network is hostile

A terminal obeys control sequences. A response could clear your screen, change
the window title or, in some terminals, write to your clipboard. So
**everything** that comes from the network is cleaned before it is drawn: not
only bodies but also headers, URLs, methods and error messages.
`sanitizeForTUI` replaces control characters with `·`, including the 8-bit
ones and single carriage returns.

`renderBody` works in this order:

1. Undo gzip, deflate or zstd, up to 1 MiB of output. The limit matters: a few
   kilobytes of gzip can expand to gigabytes.
2. Indent JSON, if that is switched on.
3. Cut to the limit: 8 KiB in a preview, 256 KiB in the viewer.
4. Show binary data as a hex dump and text after cleaning.

### Editing without damaging the request

A text editor changes a request in small ways: it adds a newline at the end,
converts tabs, or replaces bytes that are not valid text. So:

- A binary body is locked in the text editor.
- Only the fields you changed are sent back.
- The newline that `$EDITOR` appends is removed again.

### Weaknesses to volunteer

- Some database work still runs inside `Update`, such as loading a paused flow
  or wiping the history. On a very slow disk the screen would stall briefly.
- History keeps 5,000 flows in memory. Older ones are in the database, and a
  filter finds them there.
- Floating windows are drawn line by line over the panes, which hides
  everything beside them on the same lines.

### Tests to know

UI tests send messages to the model and check its state or the drawn text. No
real terminal is involved.

| Test | Protects |
|---|---|
| `TestScreenNeverExceedsTheTerminal` | Layout at different sizes |
| `TestRepeaterInsertModeTypesCommandLetters` | Letters are text in insert mode |
| `TestDetailSanitizesEveryNetworkField` | Hostile bytes |
| `TestGzipPreviewIsBounded` | Compression bombs |
| `TestHistoryKeepsBodiesOutOfMemory` | Memory use |
| `TestForwardLeavesUntouchedBinaryBodyAlone` | Unchanged bodies |
