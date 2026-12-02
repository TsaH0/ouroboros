package tui

import (
	"context"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/store"
)

type instantProvider struct{ name string }

func (p instantProvider) Name() string { return p.name }
func (p instantProvider) Run(context.Context, string) ([]recon.ReconFinding, error) {
	return []recon.ReconFinding{{Type: "host", Source: "test", Value: "a.example"}}, nil
}

// firstMsg runs cmd (expanding batches) and returns the first message of
// type T produced within the timeout.
func firstProgress(t *testing.T, cmd tea.Cmd, timeout time.Duration) (recon.ProgressUpdate, bool) {
	t.Helper()
	out := make(chan tea.Msg, 16)
	var run func(tea.Cmd)
	run = func(c tea.Cmd) {
		if c == nil {
			return
		}
		go func() {
			m := c()
			if batch, ok := m.(tea.BatchMsg); ok {
				for _, sub := range batch {
					run(sub)
				}
				return
			}
			out <- m
		}()
	}
	run(cmd)
	deadline := time.After(timeout)
	for {
		select {
		case m := <-out:
			if u, ok := m.(recon.ProgressUpdate); ok {
				return u, true
			}
		case <-deadline:
			return recon.ProgressUpdate{}, false
		}
	}
}

func TestAppKeepsListeningForReconProgress(t *testing.T) {
	engine := recon.NewEngine(recon.NewCache(), nil, []recon.ProviderMetadata{
		{Provider: instantProvider{name: "p1"}, Role: recon.RoleDiscovery},
	})
	app := NewAppModel(store.NewMemoryStore(), nil, nil)
	app.SetReconEngine(engine)

	// Handling one progress update must re-arm the listener for the next.
	_, cmd := app.Update(recon.ProgressUpdate{Provider: "p1", Status: "running"})
	if cmd == nil {
		t.Fatal("handling a progress update returned no command; later updates will never be read")
	}

	if _, err := engine.Run(context.Background(), "example.test"); err != nil {
		t.Fatalf("recon run: %v", err)
	}
	if _, ok := firstProgress(t, cmd, 2*time.Second); !ok {
		t.Fatal("the re-armed command did not deliver the next progress update")
	}
}
