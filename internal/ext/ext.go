// Package ext hosts sandboxed Starlark extensions. An extension is a .star
// file that may define any of:
//
//	NAME = "my-extension"
//	def on_request(req):          # req: dict(method, url, headers, body); edit in place or return a dict
//	def on_response(req, resp):   # resp: dict(status, headers, body)
//	def passive_check(flow):      # flow: dict(id, host, scheme, request, response); return list of finding dicts
//	ACTIONS = {"label": fn}       # fn(flow) -> string, shown by the TUI command palette
//
// headers are dicts of name -> list of strings; bodies are strings (bytes
// decoded as Latin-1 so binary data round-trips). Starlark has no file,
// network or clock access; each call is bounded by a step budget and a
// wall-clock timeout, and a failing hook never affects traffic.
package ext

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkjson"
	"go.starlark.net/syntax"

	"github.com/TsaH0/ouroboros/internal/audit"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/proxy"
)

// Limits for a single hook call.
const (
	MaxSteps    = 5_000_000
	CallTimeout = 2 * time.Second
)

// Extension is one loaded script.
type Extension struct {
	Name    string
	Path    string
	globals starlark.StringDict
	logs    *logRing
}

// Host manages loaded extensions. Safe for concurrent use.
type Host struct {
	mu   sync.RWMutex
	exts []*Extension
	logs *logRing
}

func NewHost() *Host { return &Host{logs: &logRing{max: 500}} }

// Logs returns recent log() output and errors from all extensions.
func (h *Host) Logs() []string { return h.logs.all() }

// Extensions lists the loaded extensions.
func (h *Host) Extensions() []*Extension {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return append([]*Extension(nil), h.exts...)
}

// DefaultDir is ~/.config/ouroboros/extensions.
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "ouroboros", "extensions"), nil
}

// LoadDir loads every *.star file in dir (a missing dir is not an error).
// It returns one error per file that failed; the others still load.
func (h *Host) LoadDir(dir string) []error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []error{err}
	}
	var errs []error
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".star") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		p := filepath.Join(dir, n)
		src, err := os.ReadFile(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := h.Load(p, src); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// Load compiles and initialises one extension from source.
func (h *Host) Load(path string, src []byte) error {
	e := &Extension{Path: path, Name: strings.TrimSuffix(filepath.Base(path), ".star"), logs: h.logs}
	thread := e.thread()
	ctx, cancel := context.WithTimeout(context.Background(), CallTimeout)
	defer cancel()
	stop := watch(ctx, thread)
	g, err := starlark.ExecFileOptions(&syntax.FileOptions{Set: true, While: true, Recursion: false}, thread, path, src, predeclared(e))
	stop()
	if err != nil {
		return fmt.Errorf("extension %s: %w", path, err)
	}
	e.globals = g
	if n, ok := g["NAME"].(starlark.String); ok && n != "" {
		e.Name = string(n)
	}
	h.mu.Lock()
	h.exts = append(h.exts, e)
	h.mu.Unlock()
	return nil
}

func (e *Extension) thread() *starlark.Thread {
	t := &starlark.Thread{Name: e.Name, Print: func(_ *starlark.Thread, s string) { e.logs.add(e.Name + ": " + s) }}
	t.SetMaxExecutionSteps(MaxSteps)
	return t
}

func watch(ctx context.Context, t *starlark.Thread) (stop func()) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			t.Cancel("timeout")
		case <-done:
		}
	}()
	return func() { close(done) }
}

// call invokes a global function by name with a step budget and timeout.
func (e *Extension) call(name string, args ...starlark.Value) (starlark.Value, bool, error) {
	fn, ok := e.globals[name].(starlark.Callable)
	if !ok {
		return nil, false, nil
	}
	t := e.thread()
	ctx, cancel := context.WithTimeout(context.Background(), CallTimeout)
	defer cancel()
	stop := watch(ctx, t)
	defer stop()
	v, err := starlark.Call(t, fn, args, nil)
	if err != nil {
		e.logs.add(fmt.Sprintf("%s: %s failed: %v", e.Name, name, err))
	}
	return v, true, err
}

// Has reports whether the extension defines a global function.
func (e *Extension) Has(name string) bool {
	_, ok := e.globals[name].(starlark.Callable)
	return ok
}

// Actions lists the extension's palette actions.
func (e *Extension) Actions() []string {
	d, ok := e.globals["ACTIONS"].(*starlark.Dict)
	if !ok {
		return nil
	}
	var out []string
	for _, kv := range d.Items() {
		if s, ok := starlark.AsString(kv[0]); ok {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// RunAction runs a named action on a flow and returns its text output.
func (e *Extension) RunAction(name string, f *model.Flow) (string, error) {
	d, ok := e.globals["ACTIONS"].(*starlark.Dict)
	if !ok {
		return "", errors.New("no ACTIONS")
	}
	fn, found, _ := d.Get(starlark.String(name))
	c, ok := fn.(starlark.Callable)
	if !found || !ok {
		return "", fmt.Errorf("unknown action %q", name)
	}
	t := e.thread()
	ctx, cancel := context.WithTimeout(context.Background(), CallTimeout)
	defer cancel()
	stop := watch(ctx, t)
	defer stop()
	v, err := starlark.Call(t, c, starlark.Tuple{flowDict(f)}, nil)
	if err != nil {
		return "", err
	}
	if s, ok := starlark.AsString(v); ok {
		return s, nil
	}
	return v.String(), nil
}

// --- value conversion ---

// latin1 maps bytes 1:1 to runes so binary bodies survive a round trip.
func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func fromLatin1(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if r > 0xFF {
			out = append(out, []byte(string(r))...)
			continue
		}
		out = append(out, byte(r))
	}
	return out
}

func headersValue(h http.Header) *starlark.Dict {
	d := starlark.NewDict(len(h))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals := make([]starlark.Value, len(h[k]))
		for i, v := range h[k] {
			vals[i] = starlark.String(v)
		}
		_ = d.SetKey(starlark.String(k), starlark.NewList(vals))
	}
	return d
}

func headersFrom(v starlark.Value) (http.Header, error) {
	d, ok := v.(*starlark.Dict)
	if !ok {
		return nil, fmt.Errorf("headers must be a dict, got %s", v.Type())
	}
	h := http.Header{}
	for _, kv := range d.Items() {
		k, ok := starlark.AsString(kv[0])
		if !ok {
			return nil, errors.New("header names must be strings")
		}
		switch vv := kv[1].(type) {
		case starlark.String:
			h[http.CanonicalHeaderKey(k)] = []string{string(vv)}
		case *starlark.List:
			for i := 0; i < vv.Len(); i++ {
				s, ok := starlark.AsString(vv.Index(i))
				if !ok {
					return nil, fmt.Errorf("header %s values must be strings", k)
				}
				h[http.CanonicalHeaderKey(k)] = append(h[http.CanonicalHeaderKey(k)], s)
			}
		default:
			return nil, fmt.Errorf("header %s must be a string or list", k)
		}
	}
	return h, nil
}

func dictGet(d *starlark.Dict, k string) starlark.Value {
	v, _, _ := d.Get(starlark.String(k))
	return v
}

func requestDict(r *proxy.Request) *starlark.Dict {
	d := starlark.NewDict(4)
	_ = d.SetKey(starlark.String("method"), starlark.String(r.Method))
	_ = d.SetKey(starlark.String("url"), starlark.String(r.URL.String()))
	_ = d.SetKey(starlark.String("headers"), headersValue(r.Header))
	_ = d.SetKey(starlark.String("body"), starlark.String(latin1(r.Body)))
	return d
}

func applyRequestDict(d *starlark.Dict, r *proxy.Request) error {
	if s, ok := starlark.AsString(dictGet(d, "method")); ok && s != "" {
		r.Method = s
	}
	if s, ok := starlark.AsString(dictGet(d, "url")); ok {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return fmt.Errorf("bad url %q", s)
		}
		r.URL = u
	}
	if v := dictGet(d, "headers"); v != nil {
		h, err := headersFrom(v)
		if err != nil {
			return err
		}
		r.Header = h
	}
	if s, ok := starlark.AsString(dictGet(d, "body")); ok {
		r.Body = fromLatin1(s)
	}
	return nil
}

func responseDict(r *proxy.Response) *starlark.Dict {
	d := starlark.NewDict(3)
	_ = d.SetKey(starlark.String("status"), starlark.MakeInt(r.StatusCode))
	_ = d.SetKey(starlark.String("headers"), headersValue(r.Header))
	_ = d.SetKey(starlark.String("body"), starlark.String(latin1(r.Body)))
	return d
}

func messageDict(m *model.Message, isReq bool) starlark.Value {
	if m == nil {
		return starlark.None
	}
	d := starlark.NewDict(5)
	if isReq {
		_ = d.SetKey(starlark.String("method"), starlark.String(m.Method))
		_ = d.SetKey(starlark.String("url"), starlark.String(m.URL))
	} else {
		_ = d.SetKey(starlark.String("status"), starlark.MakeInt(m.StatusCode))
	}
	_ = d.SetKey(starlark.String("headers"), headersValue(http.Header(m.Headers)))
	_ = d.SetKey(starlark.String("body"), starlark.String(latin1(m.Body)))
	return d
}

func flowDict(f *model.Flow) *starlark.Dict {
	d := starlark.NewDict(5)
	_ = d.SetKey(starlark.String("id"), starlark.String(f.ID))
	_ = d.SetKey(starlark.String("host"), starlark.String(f.Host))
	_ = d.SetKey(starlark.String("scheme"), starlark.String(f.Scheme))
	_ = d.SetKey(starlark.String("request"), messageDict(f.Request, true))
	_ = d.SetKey(starlark.String("response"), messageDict(f.Response, false))
	return d
}

func predeclared(e *Extension) starlark.StringDict {
	str1 := func(name string, fn func(string) (string, error)) *starlark.Builtin {
		return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
			var s string
			if err := starlark.UnpackPositionalArgs(b.Name(), args, kw, 1, &s); err != nil {
				return nil, err
			}
			out, err := fn(s)
			if err != nil {
				return nil, err
			}
			return starlark.String(out), nil
		})
	}
	return starlark.StringDict{
		"json": starlarkjson.Module,
		"log": starlark.NewBuiltin("log", func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
			var parts []string
			for _, a := range args {
				if s, ok := starlark.AsString(a); ok {
					parts = append(parts, s)
				} else {
					parts = append(parts, a.String())
				}
			}
			e.logs.add(e.Name + ": " + strings.Join(parts, " "))
			return starlark.None, nil
		}),
		"b64encode": str1("b64encode", func(s string) (string, error) { return base64.StdEncoding.EncodeToString(fromLatin1(s)), nil }),
		"b64decode": str1("b64decode", func(s string) (string, error) {
			b, err := base64.StdEncoding.DecodeString(s)
			return latin1(b), err
		}),
		"url_encode": str1("url_encode", func(s string) (string, error) { return url.QueryEscape(s), nil }),
		"url_decode": str1("url_decode", url.QueryUnescape),
		"sha256": str1("sha256", func(s string) (string, error) {
			h := sha256.Sum256(fromLatin1(s))
			return hex.EncodeToString(h[:]), nil
		}),
	}
}

// --- adapters ---

// RequestHook runs every extension's on_request in load order.
func (h *Host) RequestHook() proxy.RequestHook { return reqHook{h} }

// ResponseHook runs every extension's on_response.
func (h *Host) ResponseHook() proxy.ResponseHook { return respHook{h} }

type reqHook struct{ h *Host }

func (reqHook) Name() string { return "extensions" }
func (k reqHook) OnRequest(_ context.Context, _ *proxy.FlowContext, r *proxy.Request) error {
	var errs []error
	for _, e := range k.h.Extensions() {
		if !e.Has("on_request") {
			continue
		}
		d := requestDict(r)
		v, _, err := e.call("on_request", d)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name, err))
			continue
		}
		if rd, ok := v.(*starlark.Dict); ok {
			d = rd
		}
		if err := applyRequestDict(d, r); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name, err))
		}
	}
	return errors.Join(errs...)
}

type respHook struct{ h *Host }

func (respHook) Name() string { return "extensions" }
func (k respHook) OnResponse(_ context.Context, fc *proxy.FlowContext, r *proxy.Response) error {
	var errs []error
	for _, e := range k.h.Extensions() {
		if !e.Has("on_response") {
			continue
		}
		var reqV starlark.Value = starlark.None
		if fc != nil && fc.Request != nil {
			reqV = requestDict(fc.Request)
		}
		d := responseDict(r)
		v, _, err := e.call("on_response", reqV, d)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name, err))
			continue
		}
		if rd, ok := v.(*starlark.Dict); ok {
			d = rd
		}
		if st, ok := dictGet(d, "status").(starlark.Int); ok {
			if n, ok := st.Int64(); ok && n >= 100 && n <= 999 {
				r.StatusCode = int(n)
			}
		}
		if hv := dictGet(d, "headers"); hv != nil {
			hh, err := headersFrom(hv)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			r.Header = hh
		}
		if s, ok := starlark.AsString(dictGet(d, "body")); ok {
			r.Body = fromLatin1(s)
		}
	}
	return errors.Join(errs...)
}

// Check adapts every extension's passive_check to the audit engine.
func (h *Host) Check() audit.Check { return passiveCheck{h} }

type passiveCheck struct{ h *Host }

func (passiveCheck) ID() string { return "extension" }
func (c passiveCheck) Run(f *model.Flow) []model.Finding {
	var out []model.Finding
	for _, e := range c.h.Extensions() {
		if !e.Has("passive_check") {
			continue
		}
		v, _, err := e.call("passive_check", flowDict(f))
		if err != nil {
			continue
		}
		list, ok := v.(*starlark.List)
		if !ok {
			continue
		}
		for i := 0; i < list.Len(); i++ {
			d, ok := list.Index(i).(*starlark.Dict)
			if !ok {
				continue
			}
			str := func(k string) string { s, _ := starlark.AsString(dictGet(d, k)); return s }
			sev := model.Severity(strings.ToLower(str("severity")))
			if sev.Rank() == 0 && sev != model.SeverityInfo {
				sev = model.SeverityInfo
			}
			title := str("title")
			if title == "" {
				continue
			}
			out = append(out, model.Finding{
				CheckID: "ext:" + e.Name + ":" + title, Title: title, Severity: sev,
				Confidence: model.ConfidenceTentative, Evidence: str("evidence"), Detail: str("detail"),
				Remediation: str("remediation"), Source: "extension",
			})
		}
	}
	return out
}

// logRing keeps recent extension output.
type logRing struct {
	mu   sync.Mutex
	max  int
	logs []string
}

func (l *logRing) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logs = append(l.logs, time.Now().Format("15:04:05")+" "+s)
	if len(l.logs) > l.max {
		l.logs = l.logs[len(l.logs)-l.max:]
	}
}

func (l *logRing) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.logs...)
}
