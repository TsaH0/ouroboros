package proxy

import (
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/msg"
)

// A second forward/drop for the same paused flow (double key press, or the
// Repeater and the queue both acting) used to block the UI goroutine forever:
// the decision channel has room for one result and nobody reads a second.
func TestInterceptCommandsNeverBlockTheCaller(t *testing.T) {
	p := New(nil, nil, nil, nil)
	p.interceptCh.Store("f1", make(chan InterceptResult, 1))

	done := make(chan struct{})
	go func() {
		p.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: "f1"})
		p.HandleInterceptCommand(msg.ForwardInterceptedFlow{FlowID: "f1"})
		p.HandleInterceptCommandDrop(msg.DropInterceptedFlow{FlowID: "f1"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a repeated intercept decision blocked the caller")
	}

	v, _ := p.interceptCh.Load("f1")
	if got := <-v.(chan InterceptResult); got.Action != "forward" {
		t.Fatalf("first decision must win, got %q", got.Action)
	}
}
