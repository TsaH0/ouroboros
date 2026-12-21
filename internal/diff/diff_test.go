package diff

import (
	"fmt"
	"math/rand"
	"runtime"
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
	var added, removed string
	for _, c := range r.Chunks {
		switch c.Op {
		case Insert:
			added += c.Text
		case Delete:
			removed += c.Text
		}
	}
	if added != "HTTP/1.1 403 Forbidden\n" || removed != "HTTP/1.1 200 OK\nSet-Cookie: s=1\n" {
		t.Fatalf("added %q, removed %q", added, removed)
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

// Two unrelated files kept every search step in memory: gigabytes, enough to
// have the whole program killed.
func TestUnrelatedInputsUseLittleMemory(t *testing.T) {
	var a, b strings.Builder
	for i := range 4000 {
		fmt.Fprintf(&a, "a%d\n", i)
		fmt.Fprintf(&b, "b%d\n", i)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	r := Lines(a.String(), b.String())
	runtime.ReadMemStats(&after)
	if n := (after.TotalAlloc - before.TotalAlloc) >> 20; n > 100 {
		t.Errorf("allocated %d MiB", n)
	}
	if x, y := rebuild(r); x != a.String() || y != b.String() || r.Identical {
		t.Error("the diff does not describe the inputs")
	}
}

func TestDifferentBinaryDataIsNotIdentical(t *testing.T) {
	r := Words("a \xff\xfe b", "a \xfe\xff b")
	if x, y := rebuild(r); r.Identical || x != "a \xff\xfe b" || y != "a \xfe\xff b" {
		t.Errorf("identical=%v chunks=%+v", r.Identical, r.Chunks)
	}
}
