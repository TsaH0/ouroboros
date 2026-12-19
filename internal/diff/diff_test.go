package diff

import (
	"math/rand"
	"strings"
	"testing"
)

// rebuild reconstructs both sides from a diff.
func rebuild(r Result) (string, string) {
	var a, b strings.Builder
	for _, c := range r.Chunks {
		if c.Op != Insert {
			a.WriteString(c.Text)
		}
		if c.Op != Delete {
			b.WriteString(c.Text)
		}
	}
	return a.String(), b.String()
}

func TestLinesMinimalEdit(t *testing.T) {
	a := "HTTP/1.1 200 OK\nX-A: 1\nSet-Cookie: s=1\nbody\n"
	b := "HTTP/1.1 403 Forbidden\nX-A: 1\nbody\n"
	r := Lines(a, b)
	if r.Added != 1 || r.Removed != 2 || r.Identical {
		t.Fatalf("%+v", r)
	}
	if ga, gb := rebuild(r); ga != a || gb != b {
		t.Fatal("rebuild mismatch")
	}
	if !strings.Contains(r.Unified(), "- Set-Cookie: s=1") || !strings.Contains(r.Unified(), "+ HTTP/1.1 403 Forbidden") {
		t.Fatal(r.Unified())
	}
}

func TestWordsAndBytes(t *testing.T) {
	r := Words(`{"role":"user","id":1}`, `{"role":"admin","id":1}`)
	if r.Added != 1 || r.Removed != 1 {
		t.Fatalf("%+v", r.Chunks)
	}
	if !Bytes([]byte{1, 2, 3}, []byte{1, 2, 3}).Identical {
		t.Fatal("identical bytes")
	}
	rb := Bytes([]byte{1, 2, 3}, []byte{1, 9, 3})
	if rb.Added != 1 || rb.Removed != 1 {
		t.Fatalf("%+v", rb)
	}
}

func TestRandomRebuildProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alpha := "ab\n"
	gen := func() string {
		n := rng.Intn(40)
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[rng.Intn(len(alpha))]
		}
		return string(b)
	}
	for i := 0; i < 500; i++ {
		a, b := gen(), gen()
		for _, r := range []Result{Lines(a, b), Words(a, b), Bytes([]byte(a), []byte(b))} {
			if ga, gb := rebuild(r); ga != a || gb != b {
				t.Fatalf("rebuild failed for %q / %q", a, b)
			}
		}
	}
}

func TestHugeInputFallsBackToApproximate(t *testing.T) {
	a := strings.Repeat("x\n", MaxTokens)
	b := strings.Repeat("y\n", MaxTokens)
	r := Lines(a, b)
	if !r.Approximate {
		t.Fatal("expected approximate diff")
	}
	if ga, gb := rebuild(r); ga != a || gb != b {
		t.Fatal("rebuild mismatch")
	}
}
