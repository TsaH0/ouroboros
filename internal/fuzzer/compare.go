package fuzzer

import (
	"bytes"
	"html"
	"net/url"
	"slices"
	"time"
)

// Difference says how a response differs from the baseline.
type Difference uint8

const (
	DiffStatus Difference = 1 << iota
	DiffLength
	DiffGrep
	DiffSlow
)

// Baseline is what the unmodified request returns. It is sent a few times, so
// that what varies on its own (a timestamp, a token) is not reported.
type Baseline struct {
	Statuses       []int
	MinLen, MaxLen int
	MaxTime        time.Duration
	Matched        bool // the grep pattern matched
	original       string
}

func (b *Baseline) add(status, length int, took time.Duration, matched bool) {
	if len(b.Statuses) == 0 {
		b.MinLen, b.MaxLen = length, length
	}
	if !slices.Contains(b.Statuses, status) {
		b.Statuses = append(b.Statuses, status)
	}
	b.MinLen, b.MaxLen = min(b.MinLen, length), max(b.MaxLen, length)
	b.MaxTime = max(b.MaxTime, took)
	b.Matched = b.Matched || matched
}

// slow is how much longer than the slowest baseline counts as slow.
func (b *Baseline) slow(took time.Duration) bool {
	return took > b.MaxTime+time.Second && took > 3*b.MaxTime
}

func (b *Baseline) compare(status int, body []byte, payload string, took time.Duration, matched bool) Difference {
	var d Difference
	if !slices.Contains(b.Statuses, status) {
		d |= DiffStatus
	}
	if !b.lengthExplained(body, payload) {
		d |= DiffLength
	}
	if matched != b.Matched {
		d |= DiffGrep
	}
	if b.slow(took) {
		d |= DiffSlow
	}
	return d
}

// lengthExplained reports whether the length of body is a normal one, or only
// differs because the page repeats the payload where it repeated the original.
func (b *Baseline) lengthExplained(body []byte, payload string) bool {
	if n := len(body); n >= b.MinLen && n <= b.MaxLen {
		return true
	}
	if payload == "" {
		return false
	}
	for _, encode := range []func(string) string{
		func(s string) string { return s }, html.EscapeString, url.QueryEscape, url.PathEscape,
	} {
		p := encode(payload)
		perHit := len(p) - len(encode(b.original))
		for hits := bytes.Count(body, []byte(p)); hits > 0 && perHit != 0; hits-- {
			if n := len(body) - hits*perHit; n >= b.MinLen && n <= b.MaxLen {
				return true
			}
		}
	}
	return false
}
