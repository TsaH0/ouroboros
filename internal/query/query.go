// Package query implements the History/Logger filter language, e.g.
//
//	host:api.example.com status:400-599 method:POST in:scope body~"token" -ext:js
//
// A query is a conjunction of terms. A term is field:value (metadata match),
// field~value (full-text match over headers and bodies), or a bare word (URL
// and host substring, plus full-text). A leading '-' negates a term. Values
// may be double-quoted with backslash escapes.
//
// The same parsed Query compiles to a SQL WHERE clause for SQLite (with FTS5
// trigram MATCH for ~ terms) and evaluates in memory against a live flow, so
// paged loads and streaming updates always agree.
package query

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/TsaH0/ouroboros/internal/model"
)

// Fields accepted with ':' (metadata) and '~' (full text).
var (
	metaFields = map[string]bool{
		"host": true, "method": true, "status": true, "path": true, "url": true,
		"in": true, "scope": true, "source": true, "proto": true, "mime": true,
		"ext": true, "size": true, "len": true, "state": true, "tag": true,
		"id": true, "has": true,
	}
	textFields = map[string]bool{"body": true, "req": true, "resp": true, "header": true, "any": true}
)

// Term is one parsed filter term.
type Term struct {
	Field  string // "" for a bare word
	Op     byte   // ':' or '~' (0 for bare words)
	Value  string
	Negate bool

	// Pre-parsed numeric range for status/size terms.
	lo, hi int
}

// Query is a parsed filter. The zero value matches everything.
type Query struct {
	Terms []Term
	Raw   string
}

// Empty reports whether q has no terms.
func (q *Query) Empty() bool { return q == nil || len(q.Terms) == 0 }

// HasText reports whether q searches headers or bodies (~ terms and bare
// words), which needs the store or a fully loaded flow.
func (q *Query) HasText() bool {
	return q != nil && slices.ContainsFunc(q.Terms, func(t Term) bool { return t.Op == '~' || t.Field == "" })
}

// Parse parses a filter string. An unknown field or malformed value is an
// error so typos are reported instead of silently matching nothing.
func Parse(s string) (*Query, error) {
	toks, err := tokenize(s)
	if err != nil {
		return nil, err
	}
	q := &Query{Raw: strings.TrimSpace(s)}
	for _, tok := range toks {
		t, err := parseTerm(tok)
		if err != nil {
			return nil, err
		}
		q.Terms = append(q.Terms, t)
	}
	return q, nil
}

// MustParse is Parse for tests and constants.
func MustParse(s string) *Query {
	q, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return q
}

type token struct {
	field  string
	op     byte
	value  string
	negate bool
}

func tokenize(s string) ([]token, error) {
	var out []token
	i := 0
	for i < len(s) {
		for i < len(s) && unicode.IsSpace(rune(s[i])) {
			i++
		}
		if i >= len(s) {
			break
		}
		var tk token
		if s[i] == '-' && i+1 < len(s) && !unicode.IsSpace(rune(s[i+1])) {
			tk.negate = true
			i++
		}
		// Field name: letters followed by ':' or '~'.
		j := i
		for j < len(s) && (unicode.IsLetter(rune(s[j])) || s[j] == '_') {
			j++
		}
		if j > i && j < len(s) && (s[j] == ':' || s[j] == '~') {
			tk.field = strings.ToLower(s[i:j])
			tk.op = s[j]
			i = j + 1
		}
		val, n, err := readValue(s[i:])
		if err != nil {
			return nil, err
		}
		i += n
		tk.value = val
		if tk.field == "" && tk.value == "" {
			continue
		}
		out = append(out, tk)
	}
	return out, nil
}

func readValue(s string) (string, int, error) {
	if s == "" {
		return "", 0, nil
	}
	if s[0] != '"' {
		n := strings.IndexFunc(s, unicode.IsSpace)
		if n < 0 {
			n = len(s)
		}
		return s[:n], n, nil
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '"':
			return b.String(), i + 1, nil
		default:
			b.WriteByte(s[i])
		}
	}
	return "", 0, fmt.Errorf("unterminated quote in %q", s)
}

func parseTerm(tk token) (Term, error) {
	t := Term{Field: tk.field, Op: tk.op, Value: tk.value, Negate: tk.negate}
	if t.Field == "" {
		return t, nil
	}
	if t.Op == ':' && !metaFields[t.Field] {
		return t, fmt.Errorf("unknown filter field %q (try host, method, status, path, url, in, source, proto, mime, ext, size, state, tag, has)", t.Field)
	}
	if t.Op == '~' && !textFields[t.Field] {
		return t, fmt.Errorf("unknown text field %q (try body~, req~, resp~, header~, any~)", t.Field)
	}
	if t.Value == "" {
		return t, fmt.Errorf("empty value for %s%c", t.Field, t.Op)
	}
	switch t.Field {
	case "status":
		lo, hi, err := parseStatus(t.Value)
		if err != nil {
			return t, err
		}
		t.lo, t.hi = lo, hi
	case "size", "len":
		lo, hi, err := parseRange(t.Value)
		if err != nil {
			return t, fmt.Errorf("size: %w", err)
		}
		t.Field = "size"
		t.lo, t.hi = lo, hi
	case "in", "scope":
		v := strings.ToLower(t.Value)
		switch v {
		case "scope", "in", "in_scope":
			t.Value = string(model.ScopeInScope)
		case "out", "out_of_scope", "oos":
			t.Value = string(model.ScopeOutOfScope)
		case "unknown":
			t.Value = string(model.ScopeUnknown)
		default:
			return t, fmt.Errorf("in: expects scope, out or unknown")
		}
		t.Field = "in"
	case "method", "source", "proto", "ext":
		if len(splitList(t.Value)) == 0 {
			return t, fmt.Errorf("%s: needs at least one value", t.Field)
		}
	case "has":
		switch strings.ToLower(t.Value) {
		case "response", "resp", "error", "notes", "tags":
			t.Value = strings.ToLower(t.Value)
		default:
			return t, fmt.Errorf("has: expects response, error, notes or tags")
		}
	}
	return t, nil
}

// parseStatus accepts 404, 4xx, 400-499, >=400, >399, <300.
func parseStatus(v string) (int, int, error) {
	v = strings.ToLower(v)
	if len(v) == 3 && strings.HasSuffix(v, "xx") && v[0] >= '1' && v[0] <= '5' {
		base := int(v[0]-'0') * 100
		return base, base + 99, nil
	}
	return parseRange(v)
}

// parseRange accepts N, A-B, >N, >=N, <N, <=N.
func parseRange(v string) (int, int, error) {
	const inf = int(^uint(0) >> 1)
	switch {
	case strings.HasPrefix(v, ">="):
		n, err := strconv.Atoi(v[2:])
		return n, inf, err
	case strings.HasPrefix(v, "<="):
		n, err := strconv.Atoi(v[2:])
		return -1, n, err
	case strings.HasPrefix(v, ">"):
		n, err := strconv.Atoi(v[1:])
		return n + 1, inf, err
	case strings.HasPrefix(v, "<"):
		n, err := strconv.Atoi(v[1:])
		return -1, n - 1, err
	}
	if a, b, ok := strings.Cut(v, "-"); ok {
		lo, err1 := strconv.Atoi(a)
		hi, err2 := strconv.Atoi(b)
		if err1 != nil || err2 != nil || lo > hi {
			return 0, 0, fmt.Errorf("bad range %q", v)
		}
		return lo, hi, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, 0, fmt.Errorf("bad number %q", v)
	}
	return n, n, nil
}

// globOrContains matches s against pattern: a glob when the pattern contains
// '*' or '?', otherwise a case-insensitive substring test.
func globOrContains(s, pattern string) bool {
	s, pattern = strings.ToLower(s), strings.ToLower(pattern)
	if strings.ContainsAny(pattern, "*?") {
		return glob(pattern, s)
	}
	return strings.Contains(s, pattern)
}

// glob reports whether pattern matches all of s, where '*' stands for any
// characters, also '/', and '?' for one. Nothing else is special, exactly as
// in the LIKE pattern the same term becomes in SQL.
func glob(pattern, s string) bool {
	p, t := []rune(pattern), []rune(s)
	i, j := 0, 0
	star, mark := -1, 0 // last '*' and where its match ends
	for j < len(t) {
		switch {
		case i < len(p) && p[i] == '*':
			star, mark = i, j
			i++
		case i < len(p) && (p[i] == '?' || p[i] == t[j]):
			i++
			j++
		case star >= 0:
			mark++
			i, j = star+1, mark
		default:
			return false
		}
	}
	for i < len(p) && p[i] == '*' {
		i++
	}
	return i == len(p)
}

func splitList(v string) []string {
	parts := strings.Split(v, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
