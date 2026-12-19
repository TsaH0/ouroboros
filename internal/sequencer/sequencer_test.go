package sequencer

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
)

func TestRandomTokensRateWell(t *testing.T) {
	var toks []string
	for i := 0; i < 1000; i++ {
		b := make([]byte, 16)
		rand.Read(b)
		toks = append(toks, hex.EncodeToString(b))
	}
	r, err := Analyze(toks)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.FIPS {
		if !f.Pass {
			t.Errorf("FIPS %s failed for crypto/rand tokens: %s", f.Name, f.Detail)
		}
	}
	if r.Rating == "poor" || r.CharEntropy < 3.9 {
		t.Fatalf("rating %s, entropy %.2f\n%s", r.Rating, r.CharEntropy, r.Summary())
	}
}

func TestSequentialTokensRatePoor(t *testing.T) {
	var toks []string
	for i := 0; i < 1000; i++ {
		toks = append(toks, fmt.Sprintf("sess%08d", 10000000+i))
	}
	r, err := Analyze(toks)
	if err != nil {
		t.Fatal(err)
	}
	if r.Rating != "poor" {
		t.Fatalf("sequential tokens rated %s\n%s", r.Rating, r.Summary())
	}
	if r.PositionEntropy[0] != 0 {
		t.Fatal("constant prefix should have zero entropy")
	}
}

func TestTooFewTokens(t *testing.T) {
	if _, err := Analyze([]string{"a"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestExtract(t *testing.T) {
	resp := &model.Message{StatusCode: 200, Headers: map[string][]string{
		"Set-Cookie": {"sid=abc123; Path=/; HttpOnly", "other=x"}, "X-Token": {"tok"}},
		Body: []byte(`{"csrf":"zz99"}`)}
	cases := []Source{{Kind: "cookie", Name: "sid"}, {Kind: "header", Name: "x-token"}, {Kind: "regex", Regex: `"csrf":"(\w+)"`}}
	want := []string{"abc123", "tok", "zz99"}
	for i, s := range cases {
		if err := s.Compile(); err != nil {
			t.Fatal(err)
		}
		if got := s.Extract(resp); got != want[i] {
			t.Errorf("%s: %q", s.Kind, got)
		}
	}
	bad := Source{Kind: "regex", Regex: "("}
	if bad.Compile() == nil {
		t.Fatal("bad regex accepted")
	}
}
