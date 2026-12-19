package main

import (
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
)

func TestExitCodeFor(t *testing.T) {
	fs := []*model.Finding{
		{Severity: model.SeverityLow, Status: model.FindingOpen},
		{Severity: model.SeverityHigh, Status: model.FindingFalsePositive},
	}
	cases := map[string]int{"": 0, "info": 1, "low": 1, "medium": 0, "high": 0}
	for sev, want := range cases {
		if got := exitCodeFor(fs, sev); got != want {
			t.Errorf("fail-on %q = %d, want %d", sev, got, want)
		}
	}
}

func TestHeadlessRejectsBadSeverity(t *testing.T) {
	if code := runHeadless([]string{"--fail-on", "urgent", "--memory"}); code != 2 {
		t.Fatalf("code %d", code)
	}
}
