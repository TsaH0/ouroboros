package recon

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func needSh(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
}

// Output was held in memory without a limit.
func TestRunnerBoundsOutput(t *testing.T) {
	needSh(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := DefaultCommandRunner{MaxOutput: 1000}.Run(ctx, "sh", []string{"-c", "while :; do echo https://example.com/path; done"})
	if !errors.Is(err, ErrOutputTruncated) {
		t.Fatalf("err = %v", err)
	}
	if len(out) == 0 || len(out) > 1000 || !bytes.HasSuffix(out, []byte("/path\n")) {
		t.Fatalf("kept %d bytes ending in %.20q, want whole lines", len(out), out[max(0, len(out)-20):])
	}
}

func TestRunnerReportsStderrOfAFailure(t *testing.T) {
	needSh(t)
	_, err := DefaultCommandRunner{}.Run(context.Background(), "sh", []string{"-c", "echo broken >&2; exit 3"})
	if err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("err = %v", err)
	}
	out, err := DefaultCommandRunner{}.Run(context.Background(), "sh", []string{"-c", "echo fine"})
	if err != nil || string(out) != "fine\n" {
		t.Fatalf("%q, %v", out, err)
	}
}

type truncatedProvider struct{}

func (truncatedProvider) Name() string { return "big" }
func (truncatedProvider) Run(context.Context, string) ([]ReconFinding, error) {
	return []ReconFinding{{Type: "url", Source: SourceGAU, Value: "https://example.com/a"}}, ErrOutputTruncated
}

func TestTruncatedOutputKeepsItsFindings(t *testing.T) {
	s, err := NewEngine(NewCache(), nil, []ProviderMetadata{{Provider: truncatedProvider{}}}).Run(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Endpoints) != 1 || s.Providers[0].Error == "" {
		t.Fatalf("endpoints %v, status %+v", s.Endpoints, s.Providers[0])
	}
}
