package query

import (
	"bytes"
	"path"
	"strings"

	"github.com/TsaH0/ouroboros/internal/model"
)

// Match evaluates q against a flow in memory. Full-text (~) terms need the
// flow's headers and bodies; on a Partial flow they cannot be evaluated and
// are treated as matching, so a metadata listing never hides rows wrongly.
func (q *Query) Match(f *model.Flow) bool {
	if q.Empty() {
		return true
	}
	if f == nil {
		return false
	}
	s := summaryOf(f)
	for _, t := range q.Terms {
		ok := t.match(f, &s)
		if t.Negate {
			ok = !ok
		}
		if !ok {
			return false
		}
	}
	return true
}

// MatchSummary evaluates the metadata terms of q against a summary row.
// Full-text terms are treated as matching.
func (q *Query) MatchSummary(s *model.FlowSummary) bool {
	if q.Empty() {
		return true
	}
	for _, t := range q.Terms {
		if t.Op == '~' {
			continue
		}
		ok := t.matchMeta(s)
		if t.Negate {
			ok = !ok
		}
		if !ok {
			return false
		}
	}
	return true
}

func summaryOf(f *model.Flow) model.FlowSummary {
	if f.Partial && f.Summary != nil {
		return *f.Summary
	}
	return model.Summarize(f)
}

func (t Term) match(f *model.Flow, s *model.FlowSummary) bool {
	if t.Op != '~' && t.Field != "" {
		return t.matchMeta(s)
	}
	if f.Partial {
		if t.Field == "" {
			return globOrContains(s.URL, t.Value) || globOrContains(s.Host, t.Value)
		}
		return true
	}
	needle := []byte(strings.ToLower(t.Value))
	contains := func(b []byte) bool { return bytes.Contains(bytes.ToLower(b), needle) }
	headers := func(m *model.Message) bool {
		if m == nil {
			return false
		}
		for k, vs := range m.Headers {
			for _, v := range vs {
				if contains([]byte(k + ": " + v)) {
					return true
				}
			}
		}
		return false
	}
	body := func(m *model.Message) bool { return m != nil && contains(m.Body) }
	switch t.Field {
	case "":
		return globOrContains(s.URL, t.Value) || globOrContains(s.Host, t.Value) ||
			headers(f.Request) || headers(f.Response) || body(f.Request) || body(f.Response)
	case "body":
		return body(f.Request) || body(f.Response)
	case "req":
		return headers(f.Request) || body(f.Request) || (f.Request != nil && contains([]byte(f.Request.URL)))
	case "resp":
		return headers(f.Response) || body(f.Response)
	case "header":
		return headers(f.Request) || headers(f.Response)
	case "any":
		return (f.Request != nil && contains([]byte(f.Request.URL))) || headers(f.Request) ||
			headers(f.Response) || body(f.Request) || body(f.Response)
	}
	return false
}

func (t Term) matchMeta(s *model.FlowSummary) bool {
	switch t.Field {
	case "":
		return globOrContains(s.URL, t.Value) || globOrContains(s.Host, t.Value)
	case "host":
		return globOrContains(s.Host, t.Value)
	case "method":
		for _, m := range splitList(t.Value) {
			if strings.EqualFold(m, s.Method) {
				return true
			}
		}
		return false
	case "status":
		return s.Status >= t.lo && s.Status <= t.hi
	case "size":
		return s.RespLen >= t.lo && s.RespLen <= t.hi
	case "path":
		return globOrContains(s.Path, t.Value)
	case "url":
		return globOrContains(s.URL, t.Value)
	case "in":
		st := s.ScopeStatus
		if st == "" {
			st = model.ScopeUnknown
		}
		return string(st) == t.Value
	case "source":
		src := s.Source
		if src == "" {
			src = model.SourceProxy
		}
		for _, v := range splitList(t.Value) {
			if strings.EqualFold(v, string(src)) {
				return true
			}
		}
		return false
	case "proto":
		for _, v := range splitList(t.Value) {
			if strings.EqualFold(v, string(s.Protocol)) {
				return true
			}
		}
		return false
	case "mime":
		return globOrContains(s.MIME, t.Value)
	case "ext":
		p := s.Path
		if i := strings.IndexByte(p, '?'); i >= 0 {
			p = p[:i]
		}
		ext := strings.TrimPrefix(strings.ToLower(path.Ext(p)), ".")
		for _, v := range splitList(t.Value) {
			if strings.EqualFold(strings.TrimPrefix(v, "."), ext) {
				return true
			}
		}
		return false
	case "state":
		return strings.EqualFold(string(s.State), t.Value)
	case "tag":
		for _, tag := range s.Tags {
			if strings.EqualFold(tag, t.Value) {
				return true
			}
		}
		return false
	case "id":
		return strings.HasPrefix(strings.ToUpper(s.ID), strings.ToUpper(t.Value))
	case "has":
		switch t.Value {
		case "response", "resp":
			return s.Status > 0
		case "error":
			return s.Error != ""
		case "notes":
			return s.Notes != ""
		case "tags":
			return len(s.Tags) > 0
		}
	}
	return false
}
