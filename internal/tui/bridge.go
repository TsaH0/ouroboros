package tui

import (
	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/bus"
)

// bridgeBuffer absorbs bursts of proxy events while the UI is busy rendering.
const bridgeBuffer = 8192

// Bridge forwards engine events from the bus into the Bubble Tea program as
// messages. It is the only place the engine and the UI meet: the proxy never
// imports Bubble Tea. Call stop when the program exits.
func Bridge(b *bus.Bus, p *tea.Program) (stop func()) {
	sub := b.Subscribe(bridgeBuffer, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for e := range sub.C {
			p.Send(e)
		}
	}()
	return func() {
		sub.Unsubscribe()
		<-done
	}
}
