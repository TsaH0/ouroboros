package tui

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"charm.land/bubbles/v2/textarea"
	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
)

// wsSender sends one WebSocket message over a new connection (see
// repeater.HTTPService.SendWebSocket).
type wsSender func(ctx context.Context, handshake *model.Flow, opcode int, payload []byte, override bool) (*repeater.WSResult, error)

// maxWSEdit is the longest message the editor takes; a text area gets slow
// beyond it.
const maxWSEdit = 64 << 10

// wsComposer edits a captured WebSocket message to send it again.
type wsComposer struct {
	in        textarea.Model
	handshake *model.Flow
	loaded    []byte // sent as it is while the text is untouched
	shown     string // widget text right after loading
	hex       bool   // the text is hex, because the widget would change the bytes
	opcode    int
	cancel    context.CancelFunc // set while sending
	blocked   bool               // out of scope, waiting for y or n
	err       error
}

// wsSentMsg is the outcome of a send by composer c.
type wsSentMsg struct {
	c   *wsComposer
	res *repeater.WSResult
	err error
}

func newWSComposer(f *model.WSMessage, handshake *model.Flow) (*wsComposer, error) {
	switch {
	case f.Opcode != 1 && f.Opcode != 2:
		return nil, fmt.Errorf("%s frames cannot be sent again, only whole text and binary messages", f.OpcodeName())
	case f.Truncated:
		return nil, errors.New("only the start of this frame was recorded")
	case len(f.Payload) > maxWSEdit:
		return nil, fmt.Errorf("the message is longer than %s", formatByteSize(maxWSEdit))
	case handshake == nil || handshake.Request == nil:
		return nil, errors.New("the handshake of this connection is no longer stored")
	}
	c := &wsComposer{in: newTextarea("message"), handshake: handshake, loaded: f.Payload, opcode: f.Opcode}
	c.in.SetValue(string(f.Payload))
	if c.in.Value() != string(f.Payload) {
		c.hex = true
		c.in.SetValue(fmt.Sprintf("% x", f.Payload))
	}
	c.shown = c.in.Value()
	return c, nil
}

func (c *wsComposer) payload() ([]byte, error) {
	text := c.in.Value()
	if text == c.shown {
		return c.loaded, nil
	}
	if !c.hex {
		return []byte(text), nil
	}
	b, err := hex.DecodeString(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, text))
	if err != nil {
		return nil, fmt.Errorf("not valid hex: %w", err)
	}
	return b, nil
}

// submit sends the message in the background.
func (c *wsComposer) submit(send wsSender, override bool) tea.Cmd {
	payload, err := c.payload()
	if c.err = err; err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), repeaterTimeout)
	c.cancel = cancel
	handshake, opcode := c.handshake, c.opcode
	return func() tea.Msg {
		defer cancel()
		res, err := send(ctx, handshake, opcode, payload, override)
		return wsSentMsg{c: c, res: res, err: err}
	}
}

// update handles a key or a paste; closed reports that the editor is done.
func (c *wsComposer) update(m tea.Msg, send wsSender) (cmd tea.Cmd, closed bool) {
	if k, ok := m.(tea.KeyPressMsg); ok {
		switch key := k.String(); {
		case key == "esc" && !c.blocked:
			if c.cancel != nil {
				c.cancel()
			}
			return nil, true
		case c.blocked:
			switch key {
			case "y", "Y":
				c.blocked = false
				return c.submit(send, true), false
			case "n", "N", "esc":
				c.blocked = false
			}
			return nil, false
		case c.cancel != nil:
			return nil, false // sending
		case key == "f5" || key == "ctrl+j":
			return c.submit(send, false), false
		case key == "ctrl+t":
			c.opcode = 3 - c.opcode // text (1) or binary (2)
			return nil, false
		}
	}
	if c.blocked || c.cancel != nil {
		return nil, false
	}
	c.in, cmd = c.in.Update(m)
	return cmd, false
}

// sent takes the outcome of a send; done reports success.
func (c *wsComposer) sent(m wsSentMsg) (done bool) {
	c.cancel = nil
	switch {
	case errors.Is(m.err, repeater.ErrOutOfScope):
		c.blocked = true
	case m.err != nil:
		c.err = m.err
	default:
		return true
	}
	return false
}

func (c *wsComposer) view(width, height int) string {
	kind := (&model.WSMessage{Opcode: c.opcode}).OpcodeName()
	if c.hex {
		kind += ", edited as hex"
	}
	c.in.SetWidth(max(10, width))
	c.in.SetHeight(max(1, height-2))
	foot := stMuted.Render("f5/ctrl+j: send on a new connection  ctrl+t: text/binary  esc: cancel")
	switch {
	case c.blocked:
		foot = stErr.Bold(true).Render("OUT OF SCOPE — press Y to send anyway, N to cancel")
	case c.cancel != nil:
		foot = stWarn.Render("Sending, then waiting for replies…  esc: cancel")
	case c.err != nil:
		foot = stErr.Render("✗ " + strings.ReplaceAll(sanitizeForTUI(c.err.Error()), "\n", " "))
	}
	lines := strings.Split(stInsert.Render("▶ Message ("+kind+")")+"\n"+c.in.View()+"\n"+foot, "\n")
	for i, l := range lines {
		lines[i] = truncate(l, width)
	}
	return strings.Join(lines, "\n")
}
