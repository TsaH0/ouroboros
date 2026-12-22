// Package session implements session-handling rules: before a request is
// sent by the proxy or Repeater, a rule can run a "macro" request (for
// example GET /login to read a fresh CSRF token, or POST /token to refresh a
// bearer JWT), extract a value from its response and place that value into
// the outgoing request. Extracted values are cached for a TTL.
package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/TsaH0/ouroboros/internal/proxy"
)

// Rule is one session-handling rule.
type Rule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Hosts is a glob matched against the outgoing request's host name.
	Hosts string `json:"hosts"`
	// Macro is the request whose response yields the value.
	MacroMethod  string            `json:"macro_method"`
	MacroURL     string            `json:"macro_url"`
	MacroHeaders map[string]string `json:"macro_headers,omitempty"`
	MacroBody    string            `json:"macro_body,omitempty"`
	// Extract is a regex over the macro response (headers then body); the
	// first capture group is the value.
	Extract string `json:"extract"`
	// Target is "header:<Name>" (value replaces or adds that header, with
	// "{{value}}" in Template expanded) or "param:<name>" (query or form
	// parameter).
	Target   string        `json:"target"`
	Template string        `json:"template,omitempty"` // e.g. "Bearer {{value}}"; default "{{value}}"
	TTL      time.Duration `json:"ttl"`

	re *regexp.Regexp
}

func (r *Rule) compile() error {
	if r.MacroURL == "" {
		return errors.New("macro URL is required")
	}
	if u, err := url.Parse(r.MacroURL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("macro URL %q must be an absolute http(s) URL", r.MacroURL)
	}
	re, err := regexp.Compile(r.Extract)
	if err != nil {
		return fmt.Errorf("extract: %w", err)
	}
	if re.NumSubexp() < 1 {
		return errors.New("extract regex needs a capture group")
	}
	r.re = re
	if !strings.HasPrefix(r.Target, "header:") && !strings.HasPrefix(r.Target, "param:") {
		return fmt.Errorf("target must be header:<Name> or param:<name>, got %q", r.Target)
	}
	if strings.TrimSpace(r.Target[strings.IndexByte(r.Target, ':')+1:]) == "" {
		return errors.New("target name is empty")
	}
	if _, err := path.Match(r.Hosts, "x"); err != nil {
		return fmt.Errorf("hosts: %w", err)
	}
	return nil
}

func (r *Rule) matchesHost(host string) bool {
	if h, _, err := splitHostPort(host); err == nil {
		host = h
	}
	if r.Hosts == "" || r.Hosts == "*" {
		return true
	}
	ok, _ := path.Match(strings.ToLower(r.Hosts), strings.ToLower(host))
	return ok
}

func splitHostPort(h string) (string, string, error) {
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		return h[:i], h[i+1:], nil
	}
	return h, "", errors.New("no port")
}

type cached struct {
	value string
	at    time.Time
}

// macroRun is a macro in progress. value and err are set before done closes.
type macroRun struct {
	done  chan struct{}
	value string
	err   error
}

// ruleSet is one installed list of rules with the values they produced, keyed
// by rule index. Handler.Set starts a new one, so a macro that is still running
// for the previous rules cannot fill the new cache.
type ruleSet struct {
	rules []Rule // not modified once installed
	cache map[int]cached
	runs  map[int]*macroRun
}

func newRuleSet(rules []Rule) *ruleSet {
	return &ruleSet{rules: rules, cache: map[int]cached{}, runs: map[int]*macroRun{}}
}

// Handler applies the rules. Safe for concurrent use.
type Handler struct {
	mu     sync.Mutex // guards set and the maps in it
	set    *ruleSet
	client *http.Client
	now    func() time.Time
}

// New returns a handler that runs macros with client (nil = NewClient without
// a proxy).
func New(client *http.Client) *Handler {
	if client == nil {
		client = NewClient(nil)
	}
	return &Handler{set: newRuleSet(nil), client: client, now: time.Now}
}

// NewClient returns a macro client that sends through the proxy that proxyFor
// selects, as http.Transport.Proxy does.
func NewClient(proxyFor func(*http.Request) (*url.URL, error)) *http.Client {
	return &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: proxyFor, ForceAttemptHTTP2: true, MaxIdleConns: 10,
			IdleConnTimeout: time.Minute, TLSHandshakeTimeout: 10 * time.Second},
	}
}

// Set validates and installs rules, clearing cached values.
func (h *Handler) Set(rules []Rule) error {
	out := make([]Rule, len(rules))
	for i, r := range rules {
		if r.Enabled {
			if err := r.compile(); err != nil {
				return fmt.Errorf("rule %q: %w", r.Name, err)
			}
		}
		out[i] = r
	}
	h.mu.Lock()
	h.set = newRuleSet(out)
	h.mu.Unlock()
	return nil
}

// Rules returns the installed rules.
func (h *Handler) Rules() []Rule {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Rule(nil), h.set.rules...)
}

// value returns the value of rule i of set: the cached one, or a fresh one from
// its macro. Requests that need the same value at once share one macro run,
// because a login may invalidate the token an earlier login returned.
func (h *Handler) value(ctx context.Context, set *ruleSet, i int) (string, error) {
	r := &set.rules[i]
	if r.TTL <= 0 {
		return h.runMacro(ctx, r)
	}
	h.mu.Lock()
	if c, ok := set.cache[i]; ok && h.now().Sub(c.at) < r.TTL {
		h.mu.Unlock()
		return c.value, nil
	}
	run := set.runs[i]
	if run == nil {
		run = &macroRun{done: make(chan struct{})}
		set.runs[i] = run
		// Not tied to this request, which may be cancelled while others
		// wait. The client's timeout bounds it.
		go func() {
			run.value, run.err = h.runMacro(context.WithoutCancel(ctx), r)
			h.mu.Lock()
			if run.err == nil {
				set.cache[i] = cached{value: run.value, at: h.now()}
			}
			delete(set.runs, i)
			h.mu.Unlock()
			close(run.done)
		}()
	}
	h.mu.Unlock()
	select {
	case <-run.done:
		return run.value, run.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// runMacro sends the macro request of r and extracts the value.
func (h *Handler) runMacro(ctx context.Context, r *Rule) (string, error) {
	method := r.MacroMethod
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if r.MacroBody != "" {
		body = strings.NewReader(r.MacroBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.MacroURL, body)
	if err != nil {
		return "", err
	}
	for k, v := range r.MacroHeaders {
		req.Header.Set(k, v)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("macro: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	_ = resp.Header.Write(&sb)
	sb.WriteString("\r\n")
	sb.Write(b)
	m := r.re.FindStringSubmatch(sb.String())
	if len(m) < 2 {
		return "", fmt.Errorf("macro response did not match %q", r.Extract)
	}
	return m[1], nil
}

// Apply runs every matching rule against an outgoing request.
func (h *Handler) Apply(ctx context.Context, r *proxy.Request) error {
	h.mu.Lock()
	set := h.set
	h.mu.Unlock()
	var errs []error
	for i := range set.rules {
		rule := &set.rules[i] // compiled by Set when enabled
		if !rule.Enabled || !rule.matchesHost(r.URL.Host) {
			continue
		}
		v, err := h.value(ctx, set, i)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rule.Name, err))
			continue
		}
		tmpl := rule.Template
		if tmpl == "" {
			tmpl = "{{value}}"
		}
		v = strings.ReplaceAll(tmpl, "{{value}}", v)
		kind, name, _ := strings.Cut(rule.Target, ":")
		switch kind {
		case "header":
			r.Header.Set(name, v)
		case "param":
			setParam(r, name, v)
		}
	}
	return errors.Join(errs...)
}

// setParam sets a form-body parameter when the body is form-encoded and
// already has it, otherwise a query parameter.
func setParam(r *proxy.Request, name, v string) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") && !r.Truncated {
		if vals, err := url.ParseQuery(string(r.Body)); err == nil && vals.Has(name) {
			vals.Set(name, v)
			r.Body = []byte(vals.Encode())
			return
		}
	}
	q := r.URL.Query()
	q.Set(name, v)
	r.URL.RawQuery = q.Encode()
}

// Hook adapts the handler to the proxy pipeline.
func (h *Handler) Hook() proxy.RequestHook { return hook{h} }

type hook struct{ h *Handler }

func (hook) Name() string { return "session-handling" }
func (k hook) OnRequest(ctx context.Context, _ *proxy.FlowContext, r *proxy.Request) error {
	return k.h.Apply(ctx, r)
}

// Marshal / Unmarshal persist rules (settings key "session.rules").
func Marshal(rules []Rule) (string, error) {
	b, err := json.Marshal(rules)
	return string(b), err
}

func Unmarshal(s string) ([]Rule, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var r []Rule
	return r, json.Unmarshal([]byte(s), &r)
}
