// Package matchreplace implements Proxy → Match & Replace: literal or regex
// rewrites of request/response headers, bodies and the request URL, applied
// by the proxy pipeline before interception.
package matchreplace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/TsaH0/ouroboros/internal/proxy"
)

// Part selects what a rule rewrites.
type Part string

const (
	RequestHeader  Part = "request_header"
	RequestBody    Part = "request_body"
	RequestURL     Part = "request_url"
	ResponseHeader Part = "response_header"
	ResponseBody   Part = "response_body"
)

// Parts lists every part in display order.
var Parts = []Part{RequestHeader, RequestBody, RequestURL, ResponseHeader, ResponseBody}

// Rule is one rewrite. For header parts the rule sees each header as one
// "Name: value" line, like Burp: an empty Match with a Replace adds a header
// line, and a line rewritten to empty is removed.
type Rule struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Part    Part   `json:"part"`
	Match   string `json:"match"`
	Replace string `json:"replace"`
	Regex   bool   `json:"regex"`
	Comment string `json:"comment,omitempty"`

	re *regexp.Regexp
}

// Compile validates the rule.
func (r *Rule) Compile() error {
	switch r.Part {
	case RequestHeader, RequestBody, RequestURL, ResponseHeader, ResponseBody:
	default:
		return fmt.Errorf("unknown part %q", r.Part)
	}
	if r.Regex && r.Match != "" {
		re, err := regexp.Compile(r.Match)
		if err != nil {
			return fmt.Errorf("rule %q: %w", r.Match, err)
		}
		r.re = re
	}
	if r.Match == "" && r.Part != RequestHeader && r.Part != ResponseHeader {
		return fmt.Errorf("an empty match is only allowed for header rules (it adds a header)")
	}
	return nil
}

func (r *Rule) replaceString(s string) string {
	if r.re != nil {
		return r.re.ReplaceAllString(s, r.Replace)
	}
	return strings.ReplaceAll(s, r.Match, r.Replace)
}

func (r *Rule) replaceBytes(b []byte) []byte {
	if r.re != nil {
		return r.re.ReplaceAll(b, []byte(r.Replace))
	}
	return bytes.ReplaceAll(b, []byte(r.Match), []byte(r.Replace))
}

// Engine holds the active rule set; swap it with Set.
type Engine struct {
	rules atomic.Pointer[[]Rule]
}

func New() *Engine {
	e := &Engine{}
	e.rules.Store(&[]Rule{})
	return e
}

// Set validates and installs rules.
func (e *Engine) Set(rules []Rule) error {
	out := make([]Rule, len(rules))
	for i, r := range rules {
		if err := r.Compile(); err != nil {
			return err
		}
		out[i] = r
	}
	e.rules.Store(&out)
	return nil
}

// Rules returns a copy of the installed rules.
func (e *Engine) Rules() []Rule { return append([]Rule(nil), (*e.rules.Load())...) }

// Marshal / Unmarshal persist rules (settings key "matchreplace.rules").
func Marshal(rules []Rule) (string, error) {
	b, err := json.Marshal(rules)
	return string(b), err
}

func Unmarshal(s string) ([]Rule, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var r []Rule
	err := json.Unmarshal([]byte(s), &r)
	return r, err
}

// ApplyHeaders rewrites a header set with the header rules for one side.
func applyHeaders(h http.Header, rules []Rule) http.Header {
	var lines []string
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range h[k] {
			lines = append(lines, k+": "+v)
		}
	}
	for _, r := range rules {
		if r.Match == "" {
			if r.Replace != "" {
				lines = append(lines, r.Replace)
			}
			continue
		}
		for i, l := range lines {
			lines[i] = r.replaceString(l)
		}
	}
	out := http.Header{}
	for _, l := range lines {
		k, v, ok := strings.Cut(l, ":")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			continue
		}
		out[http.CanonicalHeaderKey(k)] = append(out[http.CanonicalHeaderKey(k)], strings.TrimSpace(v))
	}
	return out
}

func (e *Engine) active(parts ...Part) []Rule {
	var out []Rule
	for _, r := range *e.rules.Load() {
		if !r.Enabled {
			continue
		}
		for _, p := range parts {
			if r.Part == p {
				out = append(out, r)
			}
		}
	}
	return out
}

func filter(rules []Rule, p Part) []Rule {
	var out []Rule
	for _, r := range rules {
		if r.Part == p {
			out = append(out, r)
		}
	}
	return out
}

// RequestHook returns the proxy hook for request rules.
func (e *Engine) RequestHook() proxy.RequestHook { return reqHook{e} }

// ResponseHook returns the proxy hook for response rules.
func (e *Engine) ResponseHook() proxy.ResponseHook { return respHook{e} }

type reqHook struct{ e *Engine }

func (reqHook) Name() string { return "match-replace" }
func (h reqHook) OnRequest(_ context.Context, _ *proxy.FlowContext, r *proxy.Request) error {
	rules := h.e.active(RequestHeader, RequestBody, RequestURL)
	if len(rules) == 0 {
		return nil
	}
	if hr := filter(rules, RequestHeader); len(hr) > 0 {
		r.Header = applyHeaders(r.Header, hr)
	}
	for _, rule := range filter(rules, RequestURL) {
		if u, err := url.Parse(rule.replaceString(r.URL.String())); err == nil && u.Host != "" {
			r.URL = u
		}
	}
	if !r.Truncated {
		for _, rule := range filter(rules, RequestBody) {
			r.Body = rule.replaceBytes(r.Body)
		}
	}
	return nil
}

type respHook struct{ e *Engine }

func (respHook) Name() string { return "match-replace" }
func (h respHook) OnResponse(_ context.Context, _ *proxy.FlowContext, r *proxy.Response) error {
	rules := h.e.active(ResponseHeader, ResponseBody)
	if len(rules) == 0 {
		return nil
	}
	if hr := filter(rules, ResponseHeader); len(hr) > 0 {
		r.Header = applyHeaders(r.Header, hr)
	}
	if !r.Truncated {
		for _, rule := range filter(rules, ResponseBody) {
			r.Body = rule.replaceBytes(r.Body)
		}
	}
	return nil
}
