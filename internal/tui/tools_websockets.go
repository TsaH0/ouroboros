package tui

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/decode"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// maxWSFrames bounds the frames held in memory; the store keeps them all.
const maxWSFrames = 2000

// websocketsView lists relayed WebSocket frames, live, with the selected
// frame decoded below. It shows one connection or all of them.
type websocketsView struct {
	toolBase
	st     store.Store
	connID string // "" = every connection
	last   string // connection "a" returns to from the list of all
	frames []*model.WSMessage
	shown  []*model.WSMessage // frames that pass the filter
	cursor int
	format wsFormat
	filter filterInput
	err    error

	send    wsSender    // nil without an engine
	compose *wsComposer // open while a message is edited
}

// wsFormat is how the selected frame is shown.
type wsFormat int

const (
	wsText wsFormat = iota
	wsHex
	wsProtobuf // frames do not say what they hold, so this is the user's call
	wsFormats
)

func newWebsocketsView(st store.Store, id string) *websocketsView {
	return &websocketsView{toolBase: toolBase{id: id}, st: st, filter: newFilterInput("filter by host, direction, type or payload")}
}

func (v *websocketsView) Title() string { return "WebSockets" }
func (v *websocketsView) HelpText() string {
	return "j/k: move  G: follow live  e: edit & resend  x: text/hex/protobuf  a: one/all connections  /: filter  q: back"
}
func (v *websocketsView) IsEditing() bool { return v.filter.editing || v.compose != nil }

// show switches to a connection ("" = all) and loads its newest frames.
func (v *websocketsView) show(connID string) tea.Cmd {
	v.connID = connID
	if connID != "" {
		v.last = connID
	}
	v.frames, v.err = v.st.ListWSMessages(bg(), connID, maxWSFrames)
	v.applyFilter()
	v.cursor = clampCursor(len(v.shown)-1, len(v.shown))
	return nil
}

func (v *websocketsView) matches(f *model.WSMessage) bool {
	q := strings.ToLower(strings.TrimSpace(v.filter.in.Value()))
	if q == "" {
		return true
	}
	for _, s := range []string{f.Host, string(f.Direction), f.OpcodeName(), string(f.Payload)} {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

func (v *websocketsView) applyFilter() {
	v.shown = nil
	for _, f := range v.frames {
		if v.matches(f) {
			v.shown = append(v.shown, f)
		}
	}
	v.cursor = clampCursor(v.cursor, len(v.shown))
}

// addFrame appends a live frame. A cursor on the newest frame follows along;
// otherwise the selection stays on the same frame.
func (v *websocketsView) addFrame(f *model.WSMessage) {
	if f == nil || v.connID != "" && f.ConnID != v.connID {
		return
	}
	// The store may already have returned this frame.
	if slices.ContainsFunc(v.frames[max(0, len(v.frames)-64):], func(o *model.WSMessage) bool { return o.ID == f.ID }) {
		return
	}
	follow := v.cursor >= len(v.shown)-1
	v.frames = append(v.frames, f)
	if v.matches(f) {
		v.shown = append(v.shown, f)
	}
	if len(v.frames) > maxWSFrames {
		dropped := v.frames[0]
		v.frames = slices.Delete(v.frames, 0, 1)
		if len(v.shown) > 0 && v.shown[0] == dropped {
			v.shown = slices.Delete(v.shown, 0, 1)
			v.cursor = max(0, v.cursor-1)
		}
	}
	if follow {
		v.cursor = clampCursor(len(v.shown)-1, len(v.shown))
	}
}

func (v *websocketsView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	switch e := m.(type) {
	case msg.WSFrame:
		v.addFrame(e.Msg)
	case wsSentMsg:
		if v.compose == nil || v.compose != e.c || !v.compose.sent(e) {
			return v, nil
		}
		v.compose = nil
		replies := fmt.Sprintf("%d replies", e.res.Replies)
		if e.res.Replies == 1 {
			replies = "1 reply"
		}
		return v, tea.Batch(v.show(e.res.Flow.ID), toast("✓ Sent on a new connection · %s", replies))
	case tea.PasteMsg:
		if v.compose != nil {
			return v, v.updateCompose(m)
		}
		if v.filter.editing {
			var cmd tea.Cmd
			v.filter.in, cmd = v.filter.in.Update(m)
			v.applyFilter()
			return v, cmd
		}
	case tea.KeyPressMsg:
		if v.compose != nil {
			return v, v.updateCompose(m)
		}
		if ok, changed, cmd := v.filter.handle(e); ok {
			if changed {
				v.applyFilter()
			}
			return v, cmd
		}
		k := e.String()
		if c, ok := moveCursor(k, v.cursor, len(v.shown), v.listHeight()); ok {
			v.cursor = c
			return v, nil
		}
		switch k {
		case "x":
			v.format = (v.format + 1) % wsFormats
		case "e":
			return v, v.edit()
		case "a":
			switch {
			case v.connID != "":
				return v, v.show("")
			case v.last != "":
				return v, v.show(v.last)
			case len(v.shown) > 0:
				return v, v.show(v.shown[v.cursor].ConnID)
			}
		case "q", "esc":
			return v, func() tea.Msg { return backToListMsg{} }
		}
	}
	return v, nil
}

// edit opens the selected message in the editor. A message from the server can
// be a starting point too.
func (v *websocketsView) edit() tea.Cmd {
	if len(v.shown) == 0 {
		return nil
	}
	if v.send == nil {
		return toast("✗ Sending needs the engine")
	}
	c, err := newWSComposer(v.shown[v.cursor], v.SelectedFlow())
	if err != nil {
		return toast("✗ %v", err)
	}
	v.compose = c
	return c.in.Focus()
}

func (v *websocketsView) updateCompose(m tea.Msg) tea.Cmd {
	cmd, closed := v.compose.update(m, v.send)
	if closed {
		v.compose = nil
	}
	return cmd
}

// SelectedFlow is the handshake request of the selected frame's connection.
func (v *websocketsView) SelectedFlow() *model.Flow {
	if len(v.shown) == 0 {
		return nil
	}
	f, err := v.st.GetFlow(bg(), v.shown[v.cursor].ConnID)
	if err != nil {
		return nil
	}
	return f
}

func (v *websocketsView) listHeight() int { return max(3, (v.height-2)/2) }

func (v *websocketsView) View() string {
	source := "all connections"
	if v.connID != "" {
		source = "connection " + shortFlowID(v.connID)
	}
	head := stTitle.Render("WebSockets") + stMuted.Render(fmt.Sprintf("  %s · %d/%d frames", source, len(v.shown), len(v.frames)))
	if v.filter.editing || v.filter.in.Value() != "" {
		head += "  " + v.filter.in.View()
	}
	if v.err != nil {
		return head + "\n" + stErr.Render("✗ "+v.err.Error())
	}
	if len(v.shown) == 0 {
		return head + "\n" + stMuted.Render("No frames. They appear here as soon as a proxied page uses a WebSocket.")
	}
	lines := make([]string, len(v.shown))
	start, end := listWindow(len(v.shown), v.cursor, v.listHeight())
	for i := start; i < end; i++ {
		lines[i] = v.row(v.shown[i])
	}
	return head + "\n" + renderRows(lines, v.cursor, v.listHeight(), v.width) +
		"\n" + stMuted.Render(strings.Repeat("─", max(1, v.width))) + "\n" + v.lower(max(1, v.height-v.listHeight()-2))
}

// lower is the part below the list: the editor, or else the selected frame.
func (v *websocketsView) lower(height int) string {
	if v.compose != nil {
		return v.compose.view(v.width, height)
	}
	return v.detail(height)
}

func (v *websocketsView) row(f *model.WSMessage) string {
	arrow := stOK.Render("→")
	if f.Direction == model.WSServerToClient {
		arrow = stWarn.Render("←")
	}
	payload, _ := clip(f.Payload, 300)
	preview := strings.Join(strings.Fields(sanitizeForTUI(string(trimPartialRune(payload, len(f.Payload) > 300)))), " ")
	if isBinary(payload) {
		preview = stMuted.Render("(binary)")
	}
	host := ""
	if v.connID == "" {
		host = padRight(truncate(sanitizeForTUI(f.Host), 24), 24) + " "
	}
	return fmt.Sprintf("%s %s %-6s %6s  %s%s", f.Time.Local().Format("15:04:05.000"), arrow, f.OpcodeName(), formatByteSize(len(f.Payload)), host, preview)
}

func (v *websocketsView) detail(height int) string {
	f := v.shown[v.cursor]
	body := ""
	switch {
	case v.format == wsHex && len(f.Payload) > 0:
		_, cut := clip(f.Payload, previewBodyLimit)
		body = hexDump(f.Payload, 16, previewBodyLimit) + clipNote(cut, previewBodyLimit)
	case v.format == wsProtobuf:
		text, ok := decode.Protobuf(f.Payload)
		if !ok {
			text = "(not protobuf; x: show as text)"
		}
		body = sanitizeForTUI(text)
	default:
		body = renderBody(f.Payload, nil, "Payload", previewBody)
	}
	if f.Truncated {
		body = stWarn.Render("The frame is longer than the capture limit; only its start was recorded.") + "\n" + body
	}
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	if len(lines) > height {
		lines = append(lines[:height-1], stMuted.Render("…"))
	}
	for i, l := range lines {
		lines[i] = truncate(l, v.width)
	}
	return strings.Join(lines, "\n")
}
