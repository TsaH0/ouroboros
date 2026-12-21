package intercept

import (
	"regexp"

	"github.com/TsaH0/ouroboros/internal/model"
)

// Rule selects requests to pause. Empty fields match anything; the first
// matching rule decides (Allow true = intercept).
type Rule struct {
	Allow       bool
	Host        *regexp.Regexp
	Path        *regexp.Regexp
	Method      string
	ContentType *regexp.Regexp // request Content-Type
}

// Service decides whether a request is intercepted.
type Service interface {
	Evaluate(flow *model.Flow) bool
}

// Matcher is a first-match-wins request rule list.
type Matcher struct {
	rules []Rule
}

func NewMatcher(rules []Rule) *Matcher {
	return &Matcher{rules: rules}
}

func (m *Matcher) Evaluate(flow *model.Flow) bool {
	if flow == nil || flow.Request == nil {
		return false
	}
	for _, r := range m.rules {
		if r.Method != "" && r.Method != flow.Request.Method {
			continue
		}
		if r.Host != nil && !r.Host.MatchString(flow.Host) {
			continue
		}
		if r.Path != nil && !r.Path.MatchString(flow.Request.URL) {
			continue
		}
		if r.ContentType != nil && !r.ContentType.MatchString(model.HeaderGet(flow.Request.Headers, "Content-Type")) {
			continue
		}
		return r.Allow
	}
	return false
}

// ResponseRule selects responses to pause. Status bounds are inclusive and
// ignored when zero.
type ResponseRule struct {
	Allow       bool
	Host        *regexp.Regexp
	Path        *regexp.Regexp
	Method      string
	StatusMin   int
	StatusMax   int
	ContentType *regexp.Regexp // response Content-Type
}

// ResponseService decides whether a response is intercepted.
type ResponseService interface {
	EvaluateResponse(flow *model.Flow) bool
}

// ResponseMatcher is a first-match-wins response rule list.
type ResponseMatcher struct {
	rules []ResponseRule
}

func NewResponseMatcher(rules []ResponseRule) *ResponseMatcher {
	return &ResponseMatcher{rules: rules}
}

// Active reports whether there are any rules, so that something may be paused.
func (m *ResponseMatcher) Active() bool { return m != nil && len(m.rules) > 0 }

func (m *ResponseMatcher) EvaluateResponse(flow *model.Flow) bool {
	if flow == nil || flow.Request == nil || flow.Response == nil {
		return false
	}
	for _, r := range m.rules {
		if r.Method != "" && r.Method != flow.Request.Method {
			continue
		}
		if r.Host != nil && !r.Host.MatchString(flow.Host) {
			continue
		}
		if r.Path != nil && !r.Path.MatchString(flow.Request.URL) {
			continue
		}
		code := flow.Response.StatusCode
		if r.StatusMin != 0 && code < r.StatusMin {
			continue
		}
		if r.StatusMax != 0 && code > r.StatusMax {
			continue
		}
		if r.ContentType != nil && !r.ContentType.MatchString(model.HeaderGet(flow.Response.Headers, "Content-Type")) {
			continue
		}
		return r.Allow
	}
	return false
}
