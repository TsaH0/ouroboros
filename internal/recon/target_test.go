package recon

import (
	"context"
	"testing"
)

func TestValidateTarget(t *testing.T) {
	for raw, want := range map[string]string{
		"example.com":            "example.com",
		"  example.com \n":       "example.com",
		"https://example.com/a":  "https://example.com/a",
		"":                       "",
		"-oX/tmp/out":            "",
		"--config=/tmp/evil":     "",
		"example.com --silent":   "",
		"example.com\nother.com": "",
		"ex\x1bample.com":        "",
	} {
		got, err := ValidateTarget(raw)
		if (err != nil) != (want == "") || got != want {
			t.Errorf("ValidateTarget(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
}

// A target starting with "-" would be parsed as an option by the tools.
func TestEngineRefusesOptionLikeTarget(t *testing.T) {
	ran := false
	e := NewEngine(NewCache(), nil, []ProviderMetadata{{Provider: providerFunc(func() { ran = true })}})
	if _, err := e.Run(context.Background(), "-d"); err == nil || ran {
		t.Fatalf("err = %v, provider ran = %v; want the target refused", err, ran)
	}
}

type providerFunc func()

func (providerFunc) Name() string { return "p" }
func (f providerFunc) Run(context.Context, string) ([]ReconFinding, error) {
	f()
	return nil, nil
}
