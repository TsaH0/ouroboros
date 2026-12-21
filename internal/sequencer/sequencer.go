// Package sequencer collects session tokens from responses and estimates
// their randomness: character-level Shannon entropy, per-position entropy,
// bit-level bias and the FIPS 140-2 monobit, poker and runs tests.
package sequencer

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/TsaH0/ouroboros/internal/model"
)

// Source says where a token is extracted from.
type Source struct {
	Kind  string // "cookie", "header" or "regex"
	Name  string // cookie or header name
	Regex string // for "regex": first capture group (or whole match) in headers+body
	re    *regexp.Regexp
}

// Compile validates the source.
func (s *Source) Compile() error {
	switch s.Kind {
	case "cookie", "header":
		if s.Name == "" {
			return errors.New("name is required")
		}
	case "regex":
		re, err := regexp.Compile(s.Regex)
		if err != nil {
			return err
		}
		s.re = re
	default:
		return fmt.Errorf("unknown source kind %q", s.Kind)
	}
	return nil
}

// Extract returns the token from a response, or "".
func (s *Source) Extract(resp *model.Message) string {
	if resp == nil {
		return ""
	}
	switch s.Kind {
	case "cookie":
		hdr := http.Header{}
		for k, v := range resp.Headers {
			for _, x := range v {
				hdr.Add(k, x)
			}
		}
		for _, c := range (&http.Response{Header: hdr}).Cookies() {
			if c.Name == s.Name {
				return c.Value
			}
		}
	case "header":
		return model.HeaderGet(resp.Headers, s.Name)
	case "regex":
		if s.re == nil {
			if s.Compile() != nil {
				return ""
			}
		}
		decoded, _ := resp.Decoded()
		text := string(decoded.WireBytes(false))
		m := s.re.FindStringSubmatch(text)
		if len(m) > 1 {
			return m[1]
		}
		if len(m) == 1 {
			return m[0]
		}
	}
	return ""
}

// Report summarises a token sample.
type Report struct {
	Count           int
	Unique          int
	MinLen, MaxLen  int
	Charset         string  // observed characters, sorted
	CharEntropy     float64 // bits per character over all characters
	EffectiveBits   float64 // sum of per-position entropy
	PositionEntropy []float64
	BitBias         []float64 // fraction of 1s per bit position of the encoded sample
	FIPS            []FIPSResult
	Rating          string // poor / reasonable / good / excellent
	Notes           []string
}

// FIPSResult is one FIPS 140-2 statistical test over 20,000 bits.
type FIPSResult struct {
	Name   string
	Pass   bool
	Detail string
}

// MinSample is the smallest useful sample.
const MinSample = 20

// Analyze computes the report. Tokens of differing lengths are analysed
// position by position up to the shortest length.
func Analyze(tokens []string) (*Report, error) {
	if len(tokens) < MinSample {
		return nil, fmt.Errorf("need at least %d tokens, have %d", MinSample, len(tokens))
	}
	r := &Report{Count: len(tokens), MinLen: math.MaxInt}
	seen := map[string]bool{}
	freq := map[rune]int{}
	total := 0
	runes := make([][]rune, len(tokens))
	for i, t := range tokens {
		seen[t] = true
		runes[i] = []rune(t)
		n := len(runes[i])
		r.MinLen = min(r.MinLen, n)
		r.MaxLen = max(r.MaxLen, n)
		for _, c := range t {
			freq[c]++
			total++
		}
	}
	r.Unique = len(seen)
	chars := make([]rune, 0, len(freq))
	for c := range freq {
		chars = append(chars, c)
	}
	sort.Slice(chars, func(i, j int) bool { return chars[i] < chars[j] })
	r.Charset = string(chars)
	r.CharEntropy = entropy(freq, total)

	// Per-position entropy, bounded by log2(sample size) per position.
	for pos := 0; pos < r.MinLen; pos++ {
		pf := map[rune]int{}
		for _, t := range runes {
			pf[t[pos]]++
		}
		h := entropy(pf, len(tokens))
		r.PositionEntropy = append(r.PositionEntropy, h)
		r.EffectiveBits += h
	}
	if r.Unique < r.Count {
		r.Notes = append(r.Notes, fmt.Sprintf("%d duplicate tokens in the sample", r.Count-r.Unique))
	}
	if cap := math.Log2(float64(len(tokens))); cap > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("per-position entropy cannot exceed log2(sample)=%.1f bits; collect more tokens for a tighter estimate", cap))
	}

	bits := encodeBits(tokens, chars, r.MinLen)
	r.BitBias = bitBias(bits, tokens, chars, r.MinLen)
	if len(bits) >= 20000 {
		r.FIPS = fips(bits[:20000])
	} else {
		r.Notes = append(r.Notes, fmt.Sprintf("FIPS tests need 20,000 bits; sample has %d", len(bits)))
	}
	r.Rating = rate(r)
	return r, nil
}

func entropy(freq map[rune]int, total int) float64 {
	if total == 0 {
		return 0
	}
	h := 0.0
	for _, n := range freq {
		p := float64(n) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

// bitsPerChar is the width used to encode one character of the charset.
func bitsPerChar(chars []rune) int {
	w := 1
	for (1 << w) < len(chars) {
		w++
	}
	return w
}

// encodeBits maps every character to its index in the charset and emits
// the low bits; only characters within the shortest token length are used.
func encodeBits(tokens []string, chars []rune, length int) []byte {
	idx := map[rune]int{}
	for i, c := range chars {
		idx[c] = i
	}
	w := bitsPerChar(chars)
	var out []byte
	for _, t := range tokens {
		rs := []rune(t)
		for _, c := range rs[:length] {
			v := idx[c]
			for b := w - 1; b >= 0; b-- {
				out = append(out, byte((v>>b)&1))
			}
		}
	}
	return out
}

func bitBias(bits []byte, tokens []string, chars []rune, length int) []float64 {
	per := bitsPerChar(chars) * length
	if per == 0 || len(tokens) == 0 {
		return nil
	}
	ones := make([]int, per)
	for i, b := range bits {
		ones[i%per] += int(b)
	}
	out := make([]float64, per)
	for i := range ones {
		out[i] = float64(ones[i]) / float64(len(tokens))
	}
	return out
}

// fips runs the FIPS 140-2 monobit, poker and runs tests on 20,000 bits.
func fips(bits []byte) []FIPSResult {
	var res []FIPSResult
	ones := 0
	for _, b := range bits {
		ones += int(b)
	}
	res = append(res, FIPSResult{"monobit", ones > 9725 && ones < 10275, fmt.Sprintf("%d ones (pass 9726–10274)", ones)})

	var counts [16]int
	for i := 0; i+4 <= len(bits); i += 4 {
		counts[bits[i]<<3|bits[i+1]<<2|bits[i+2]<<1|bits[i+3]]++
	}
	sum := 0.0
	for _, c := range counts {
		sum += float64(c * c)
	}
	x := 16.0/5000.0*sum - 5000
	res = append(res, FIPSResult{"poker", x > 2.16 && x < 46.17, fmt.Sprintf("X=%.2f (pass 2.16–46.17)", x)})

	limits := [][2]int{{2315, 2685}, {1114, 1386}, {527, 723}, {240, 384}, {103, 209}, {103, 209}}
	var runs [2][6]int
	longest := 0
	for i := 0; i < len(bits); {
		j := i
		for j < len(bits) && bits[j] == bits[i] {
			j++
		}
		l := j - i
		longest = max(longest, l)
		runs[bits[i]][min(l, 6)-1]++
		i = j
	}
	runsOK := true
	for v := 0; v < 2; v++ {
		for k := 0; k < 6; k++ {
			if runs[v][k] < limits[k][0] || runs[v][k] > limits[k][1] {
				runsOK = false
			}
		}
	}
	res = append(res, FIPSResult{"runs", runsOK, fmt.Sprintf("zeros %v ones %v", runs[0], runs[1])})
	res = append(res, FIPSResult{"long run", longest < 26, fmt.Sprintf("longest run %d (pass < 26)", longest)})
	return res
}

func rate(r *Report) string {
	fail := 0
	for _, f := range r.FIPS {
		if !f.Pass {
			fail++
		}
	}
	switch {
	case r.Unique < r.Count || r.EffectiveBits < 32 || fail >= 2:
		return "poor"
	case r.EffectiveBits < 64 || fail == 1:
		return "reasonable"
	case r.EffectiveBits < 100:
		return "good"
	}
	return "excellent"
}

// Summary renders the report as text.
func (r *Report) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Overall: %s\n", strings.ToUpper(r.Rating))
	fmt.Fprintf(&b, "Tokens: %d (%d unique)  length %d–%d\n", r.Count, r.Unique, r.MinLen, r.MaxLen)
	fmt.Fprintf(&b, "Charset (%d): %s\n", len([]rune(r.Charset)), r.Charset)
	fmt.Fprintf(&b, "Character entropy: %.2f bits/char\n", r.CharEntropy)
	fmt.Fprintf(&b, "Effective entropy: %.1f bits (sum of per-position entropy)\n", r.EffectiveBits)
	for _, f := range r.FIPS {
		mark := "PASS"
		if !f.Pass {
			mark = "FAIL"
		}
		fmt.Fprintf(&b, "FIPS %-9s %s  %s\n", f.Name, mark, f.Detail)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	return b.String()
}
