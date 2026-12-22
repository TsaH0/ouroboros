// Package fuzzer sends one request many times with a different payload in one
// marked position, and reports which responses differ from the normal one. It
// knows nothing about the UI or about how requests are sent: the engine gives
// it a Sender, which enforces the scope.
package fuzzer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/repeater"
)

// Marker surrounds the part of the request that payloads replace.
const Marker = "§"

type slotKind int

const (
	slotMethod slotKind = iota
	slotURL
	slotHeader
	slotBody
)

// slot is one text of a request that can hold the marked position.
type slot struct {
	kind   slotKind
	header string // name, for slotHeader
	n      int    // index among the values of that header
	text   string
}

func slots(e repeater.Edits) []slot {
	out := []slot{{kind: slotMethod, text: e.Method}, {kind: slotURL, text: e.URL}}
	names := make([]string, 0, len(e.Headers))
	for name := range e.Headers {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		for i, v := range e.Headers[name] {
			out = append(out, slot{kind: slotHeader, header: name, n: i, text: v})
		}
	}
	return append(out, slot{kind: slotBody, text: string(e.Body)})
}

// with returns e with the text of s replaced. e itself is not changed.
func (s slot) with(e repeater.Edits, text string) repeater.Edits {
	switch s.kind {
	case slotMethod:
		e.Method = text
	case slotURL:
		e.URL = text
	case slotHeader:
		h := make(map[string][]string, len(e.Headers))
		for k, v := range e.Headers {
			h[k] = v
		}
		h[s.header] = slices.Clone(h[s.header])
		h[s.header][s.n] = text
		e.Headers = h
	case slotBody:
		e.Body = []byte(text)
	}
	return e
}

// Template is a request with one marked position.
type Template struct {
	edits         repeater.Edits
	slot          slot
	before, after string
	Original      string // the marked text, sent for the baseline
	encodable     bool
}

// ParseTemplate finds the two markers in e.
func ParseTemplate(e repeater.Edits) (*Template, error) {
	for name := range e.Headers {
		if strings.Contains(name, Marker) {
			return nil, errors.New("mark the value of a header, not its name")
		}
	}
	total := 0
	var at slot
	for _, s := range slots(e) {
		if n := strings.Count(s.text, Marker); n > 0 {
			total += n
			at = s
		}
	}
	switch {
	case total == 0:
		return nil, errors.New("no position is marked")
	case total != 2:
		return nil, fmt.Errorf("mark one position with two %s, found %d", Marker, total)
	case strings.Count(at.text, Marker) != 2:
		return nil, fmt.Errorf("both %s must be in the same field", Marker)
	}
	parts := strings.SplitN(at.text, Marker, 3)
	form := strings.HasPrefix(strings.ToLower(model.HeaderGet(e.Headers, "Content-Type")), "application/x-www-form-urlencoded")
	return &Template{
		edits: e, slot: at, before: parts[0], Original: parts[1], after: parts[2],
		encodable: at.kind == slotURL || at.kind == slotBody && form,
	}, nil
}

// Baseline is the request with the original text in place, byte for byte.
func (t *Template) Baseline() repeater.Edits {
	return t.slot.with(t.edits, t.before+t.Original+t.after)
}

// Render returns the request with payload in the marked position. In URLs and
// form bodies the payload is percent-encoded, unless raw is set.
func (t *Template) Render(payload string, raw bool) (repeater.Edits, error) {
	if t.encodable && !raw {
		payload = strings.ReplaceAll(url.QueryEscape(payload), "+", "%20")
	}
	text := t.before + payload + t.after
	switch t.slot.kind {
	case slotURL:
		// These would end the request line early or never be sent.
		if strings.ContainsFunc(payload, func(r rune) bool { return r == '#' || unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return repeater.Edits{}, errors.New("not possible in a URL without encoding")
		}
	case slotMethod:
		if text == "" || strings.ContainsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return repeater.Edits{}, errors.New("not a valid method")
		}
	}
	return t.slot.with(t.edits, text), nil
}

// Strip returns e without markers.
func Strip(e repeater.Edits) repeater.Edits {
	for _, s := range slots(e) {
		if strings.Contains(s.text, Marker) {
			e = s.with(e, strings.ReplaceAll(s.text, Marker, ""))
		}
	}
	return e
}

// span is a byte range.
type span struct{ from, to int }

// Suggest returns e marked at each position worth trying, one request per
// position: query values, path segments with a digit, form or JSON values, and
// cookies. Existing markers are dropped.
func Suggest(e repeater.Edits) []repeater.Edits {
	e = Strip(e)
	var out []repeater.Edits
	for _, s := range slots(e) {
		for _, p := range candidates(e, s) {
			out = append(out, s.with(e, s.text[:p.from]+Marker+s.text[p.from:p.to]+Marker+s.text[p.to:]))
		}
	}
	return out
}

func candidates(e repeater.Edits, s slot) []span {
	switch s.kind {
	case slotURL:
		return urlSpans(s.text)
	case slotHeader:
		if strings.EqualFold(s.header, "Cookie") {
			return pairSpans(s.text, 0, ';')
		}
	case slotBody:
		mime := model.MIMEOf(e.Headers)
		switch {
		case mime == "application/x-www-form-urlencoded":
			return pairSpans(s.text, 0, '&')
		case strings.HasSuffix(mime, "json"):
			return jsonSpans(e.Body)
		}
	}
	return nil
}

func urlSpans(raw string) []span {
	end := len(raw)
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		end = i
	}
	pathEnd := end
	var out []span
	if q := strings.IndexByte(raw[:end], '?'); q >= 0 {
		pathEnd = q
		out = pairSpans(raw[:end], q+1, '&')
	}
	from := 0
	if i := strings.Index(raw[:pathEnd], "://"); i >= 0 {
		from = i + 3
	}
	slash := strings.IndexByte(raw[from:pathEnd], '/')
	if slash < 0 {
		return out
	}
	for from += slash + 1; from <= pathEnd; {
		to := pathEnd
		if i := strings.IndexByte(raw[from:pathEnd], '/'); i >= 0 {
			to = from + i
		}
		if strings.ContainsAny(raw[from:to], "0123456789") {
			out = append(out, span{from, to})
		}
		from = to + 1
	}
	return out
}

// pairSpans returns the values of name=value pairs in s[from:].
func pairSpans(s string, from int, sep byte) []span {
	var out []span
	for from < len(s) {
		to := len(s)
		if i := strings.IndexByte(s[from:], sep); i >= 0 {
			to = from + i
		}
		if eq := strings.IndexByte(s[from:to], '='); eq >= 0 {
			out = append(out, span{from + eq + 1, to})
		}
		from = to + 1
	}
	return out
}

// jsonSpans returns the strings (without quotes), numbers and booleans that are
// values in body, not keys. It returns what it found before a syntax error.
func jsonSpans(body []byte) []span {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var out []span
	type level struct{ object, value bool } // value: the next token in an object is a value
	var stack []level
	for {
		prev := int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		isKey := false
		if n := len(stack); n > 0 && stack[n-1].object {
			isKey = !stack[n-1].value
			stack[n-1].value = !stack[n-1].value
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				stack = append(stack, level{object: d == '{'})
			default:
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if isKey || tok == nil {
			continue
		}
		from, to := prev, int(dec.InputOffset())
		for from < to && strings.IndexByte(" \t\r\n:,", body[from]) >= 0 {
			from++
		}
		if _, ok := tok.(string); ok {
			from, to = from+1, to-1
		}
		out = append(out, span{from, to})
	}
}
