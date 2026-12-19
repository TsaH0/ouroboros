// Package diff is the Comparer engine: line, word and byte diffs between two
// messages using the Myers O(ND) algorithm, with a size guard.
package diff

import (
	"strings"
	"unicode"
)

// Op is an edit operation.
type Op int

const (
	Equal Op = iota
	Insert
	Delete
)

// Chunk is a run of tokens with the same operation.
type Chunk struct {
	Op   Op
	Text string
}

// Result is a diff plus summary counts.
type Result struct {
	Chunks    []Chunk
	Added     int // tokens
	Removed   int
	Identical bool
	// Approximate is true when the inputs were too large for an exact diff
	// and a common prefix/suffix split was used instead.
	Approximate bool
}

// MaxTokens bounds the exact diff (Myers is O((N+M)·D) time and memory).
const MaxTokens = 20000

// Lines diffs line by line.
func Lines(a, b string) Result { return run(splitKeep(a, '\n'), splitKeep(b, '\n')) }

// Words diffs on word and whitespace boundaries.
func Words(a, b string) Result { return run(words(a), words(b)) }

// Bytes diffs byte by byte (render with a hex view).
func Bytes(a, b []byte) Result {
	ta := make([]string, len(a))
	for i, c := range a {
		ta[i] = string([]byte{c})
	}
	tb := make([]string, len(b))
	for i, c := range b {
		tb[i] = string([]byte{c})
	}
	return run(ta, tb)
}

func splitKeep(s string, sep byte) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			out = append(out, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func words(s string) []string {
	var out []string
	var cur strings.Builder
	kind := -1
	for _, r := range s {
		k := 0
		switch {
		case unicode.IsSpace(r):
			k = 1
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_':
			k = 2
		default:
			k = 3 // punctuation: one token each
		}
		if cur.Len() > 0 && (k != kind || k == 3) {
			out = append(out, cur.String())
			cur.Reset()
		}
		cur.WriteRune(r)
		kind = k
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func run(a, b []string) Result {
	// Trim the common prefix and suffix first: cheap and usually most of it.
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	var res Result
	add := func(op Op, toks []string) {
		if len(toks) == 0 {
			return
		}
		text := strings.Join(toks, "")
		switch op {
		case Insert:
			res.Added += len(toks)
		case Delete:
			res.Removed += len(toks)
		}
		if n := len(res.Chunks); n > 0 && res.Chunks[n-1].Op == op {
			res.Chunks[n-1].Text += text
			return
		}
		res.Chunks = append(res.Chunks, Chunk{Op: op, Text: text})
	}
	add(Equal, a[:pre])
	ma, mb := a[pre:len(a)-suf], b[pre:len(b)-suf]
	if len(ma)+len(mb) > MaxTokens {
		res.Approximate = true
		add(Delete, ma)
		add(Insert, mb)
	} else {
		for _, e := range myers(ma, mb) {
			add(e.op, e.toks)
		}
	}
	add(Equal, a[len(a)-suf:])
	res.Identical = res.Added == 0 && res.Removed == 0
	return res
}

type edit struct {
	op   Op
	toks []string
}

// myers returns the shortest edit script from a to b.
func myers(a, b []string) []edit {
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil
	}
	max := n + m
	off := max
	v := make([]int, 2*max+2)
	var trace [][]int
	for d := 0; d <= max; d++ {
		trace = append(trace, append([]int(nil), v...))
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				return backtrack(trace, a, b, d, off)
			}
		}
	}
	return nil
}

func backtrack(trace [][]int, a, b []string, d, off int) []edit {
	x, y := len(a), len(b)
	var rev []edit
	push := func(op Op, tok string) { rev = append(rev, edit{op: op, toks: []string{tok}}) }
	for ; d > 0; d-- {
		v := trace[d]
		k := x - y
		var pk int
		if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := v[off+pk]
		py := px - pk
		for x > px && y > py {
			x--
			y--
			push(Equal, a[x])
		}
		if x == px {
			y--
			push(Insert, b[y])
		} else {
			x--
			push(Delete, a[x])
		}
	}
	for x > 0 && y > 0 {
		x--
		y--
		push(Equal, a[x])
	}
	out := make([]edit, 0, len(rev))
	for i := len(rev) - 1; i >= 0; i-- {
		out = append(out, rev[i])
	}
	return out
}

// Unified renders a line diff as unified-style text (no hunk headers).
func (r Result) Unified() string {
	var b strings.Builder
	for _, c := range r.Chunks {
		prefix := "  "
		switch c.Op {
		case Insert:
			prefix = "+ "
		case Delete:
			prefix = "- "
		}
		for _, line := range splitKeep(c.Text, '\n') {
			b.WriteString(prefix)
			b.WriteString(strings.TrimSuffix(line, "\n"))
			b.WriteByte('\n')
		}
	}
	return b.String()
}
