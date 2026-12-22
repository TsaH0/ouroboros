// Package engine is the UI-agnostic core of Ouroboros. It owns the store,
// the event bus, the proxy pipeline and every tool (Repeater, passive
// scanner, sitemap, logger, Match & Replace, session handling, extensions,
// recon) and wires them together through bus subscriptions. The TUI and the
// headless runner are its clients; the MCP server only reads the database.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"sync"

	"github.com/TsaH0/ouroboros/internal/audit"
	"github.com/TsaH0/ouroboros/internal/bus"
	"github.com/TsaH0/ouroboros/internal/ext"
	"github.com/TsaH0/ouroboros/internal/fuzzer"
	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/logger"
	"github.com/TsaH0/ouroboros/internal/matchreplace"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/repeater"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/session"
	"github.com/TsaH0/ouroboros/internal/sitemap"
	"github.com/TsaH0/ouroboros/internal/store"
)

// Settings keys persisted in the store.
const (
	KeyMatchReplace = "matchreplace.rules"
	KeySessions     = "session.rules"
	KeyProxyOptions = "proxy.options"
	KeyAudit        = "audit.options"
)

// Config selects optional behaviour at start-up.
type Config struct {
	// ExtensionsDir is scanned for *.star files ("" = no extensions).
	ExtensionsDir string
	// LoadCA loads (or creates) the MITM CA; without it HTTPS is tunnelled.
	LoadCA bool
	// Logf receives non-fatal start-up warnings (nil = log.Printf).
	Logf func(format string, args ...any)
}

// AuditOptions are the persisted passive-scanner settings.
type AuditOptions struct {
	Enabled     bool `json:"enabled"`
	InScopeOnly bool `json:"in_scope_only"`
}

// Engine is the running core.
type Engine struct {
	Store        store.Store
	Bus          *bus.Bus
	Scope        *scope.Manager
	Proxy        *proxy.Proxy
	Repeater     *repeater.HTTPService
	Audit        *audit.Engine
	Sitemap      *sitemap.Tree
	Logger       *logger.Log
	MatchReplace *matchreplace.Engine
	Sessions     *session.Handler
	Ext          *ext.Host
	Recon        *recon.Engine
	CA           *proxy.CACert

	ExtErrors []error

	logf      func(format string, args ...any)
	mu        sync.Mutex
	attack    *fuzzer.Attack // the latest one
	stops     []func()
	saved     proxy.Options // as persisted, without command-line overrides
	closed    bool
	closeOnce sync.Once
}

// New builds an engine on st. The caller owns st and closes it after Close.
func New(ctx context.Context, st store.Store, cfg Config) (*Engine, error) {
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	e := &Engine{
		Store:        st,
		logf:         logf,
		Bus:          bus.New(),
		Sitemap:      sitemap.New(),
		Logger:       logger.New(logger.DefaultCapacity),
		MatchReplace: matchreplace.New(),
		Ext:          ext.NewHost(),
	}
	e.Scope = scope.NewManager(st)
	if err := e.Scope.Load(ctx); err != nil {
		// Not the same as having no rules: the default would widen the scope.
		logf("warning: load scope rules: %v", err)
	} else if len(e.Scope.Rules()) == 0 {
		if _, err := e.Scope.AddRule(ctx, scope.Rule{
			Kind: scope.RuleKindHost, Pattern: "*", MatchMode: scope.MatchModeWildcard,
			Action: scope.ActionInclude, Enabled: true, Note: "Default wildcard scope (* all hosts)",
		}); err != nil {
			logf("warning: add default scope rule: %v", err)
		}
	}
	e.Proxy = proxy.New(st, e.Bus, e.Scope, intercept.NewMatcher(nil))
	e.Proxy.SetLogf(logf)
	if cfg.LoadCA {
		ca, err := proxy.LoadOrGenerateCA()
		if err != nil {
			logf("warning: could not load CA, MITM disabled: %v", err)
		} else {
			e.CA = ca
			e.Proxy.SetCA(ca)
		}
	}
	// Every tool leaves through the same upstream proxy, with the same TLS
	// settings, as proxied traffic.
	macros := session.NewClient(e.Proxy.UpstreamFor)
	if tr, ok := macros.Transport.(*http.Transport); ok {
		macros.Transport = e.Proxy.Transport(tr)
	}
	e.Sessions = session.New(macros)
	e.Repeater = repeater.NewHTTPService(e.Scope)
	e.Repeater.WrapTransports(e.Proxy.Transport)
	e.Repeater.SetUpstreamProxy(e.Proxy.UpstreamFor)
	e.Repeater.SetRecorder(e.RecordFlow)
	e.Repeater.SetFrameRecorder(e.RecordFrame)
	e.Repeater.SetSessionHandler(e.Sessions)
	e.Audit = audit.New(st, e.Bus)
	e.Audit.SetLogf(logf)

	if cfg.ExtensionsDir != "" {
		e.ExtErrors = e.Ext.LoadDir(cfg.ExtensionsDir)
		for _, err := range e.ExtErrors {
			logf("warning: %v", err)
		}
	}
	e.Audit.AddCheck(e.Ext.Check())
	e.loadSettings(ctx, logf)
	e.rebuildHooks()
	e.Audit.Start(2)
	e.seed(ctx)
	e.subscribe()
	return e, nil
}

func (e *Engine) loadSettings(ctx context.Context, logf func(string, ...any)) {
	if s, _ := e.Store.GetSetting(ctx, KeyMatchReplace); s != "" {
		if rules, err := matchreplace.Unmarshal(s); err != nil || e.MatchReplace.Set(rules) != nil {
			logf("warning: ignoring invalid saved match & replace rules")
		}
	}
	if s, _ := e.Store.GetSetting(ctx, KeySessions); s != "" {
		if rules, err := session.Unmarshal(s); err != nil || e.Sessions.Set(rules) != nil {
			logf("warning: ignoring invalid saved session rules")
		}
	}
	if s, _ := e.Store.GetSetting(ctx, KeyProxyOptions); s != "" {
		var o proxy.Options
		if json.Unmarshal([]byte(s), &o) != nil || e.Proxy.SetOptions(o) != nil {
			logf("warning: ignoring invalid saved proxy options")
		}
	}
	e.saved = e.Proxy.Options()
	ao := AuditOptions{Enabled: true, InScopeOnly: true}
	if s, _ := e.Store.GetSetting(ctx, KeyAudit); s != "" {
		_ = json.Unmarshal([]byte(s), &ao)
	}
	e.Audit.SetEnabled(ao.Enabled)
	e.Audit.SetInScopeOnly(ao.InScopeOnly)
}

// rebuildHooks installs the pipeline: Match & Replace, then extensions,
// then session handling on requests; Match & Replace then extensions on
// responses.
func (e *Engine) rebuildHooks() {
	e.Proxy.SetHooks(&proxy.Hooks{
		Request:  []proxy.RequestHook{e.MatchReplace.RequestHook(), e.Ext.RequestHook(), e.Sessions.Hook()},
		Response: []proxy.ResponseHook{e.MatchReplace.ResponseHook(), e.Ext.ResponseHook()},
	})
}

// seed rebuilds in-memory views (sitemap, logger) from stored history.
func (e *Engine) seed(ctx context.Context) {
	if flows, err := e.Store.ListRecentFlows(ctx, 20000); err == nil {
		for _, f := range flows {
			e.Sitemap.AddFlow(f)
			e.Logger.Add(f)
		}
	}
	e.seedIssues(ctx)
	if runs, err := e.Store.ListRecon(ctx); err == nil {
		for _, r := range runs {
			e.addDiscovered(r)
		}
	}
}

// seedIssues counts the stored findings in the sitemap.
func (e *Engine) seedIssues(ctx context.Context) {
	if fs, err := e.Store.ListFindings(ctx, store.FindingFilter{Limit: 5000}); err == nil {
		for _, f := range fs {
			e.Sitemap.AddIssue(f.URL)
		}
	}
}

// RecordRecon stores a finished recon run and adds its URLs to the sitemap.
// Recording the same run again (a cached result) does not store it twice.
func (e *Engine) RecordRecon(ctx context.Context, r *recon.ReconSummary) error {
	if r == nil {
		return nil
	}
	e.addDiscovered(r)
	last, err := e.Store.GetRecon(ctx, r.Target)
	if err != nil {
		return fmt.Errorf("read previous recon run: %w", err)
	}
	if last != nil && last.CreatedAt.Equal(r.CreatedAt) {
		return nil
	}
	if err := e.Store.SaveRecon(ctx, r); err != nil {
		return fmt.Errorf("save recon run: %w", err)
	}
	return nil
}

func (e *Engine) addDiscovered(r *recon.ReconSummary) {
	for _, ep := range r.Endpoints {
		e.Sitemap.AddDiscovered(ep.URL)
	}
}

func (e *Engine) subscribe() {
	stop := bus.Handle(e.Bus, 16384, func(ev any) {
		switch v := ev.(type) {
		case msg.FlowCompleted:
			f := v.Flow
			if f == nil || f.Request == nil {
				return
			}
			e.Logger.Add(f)
			if f.State == model.FlowCompleted {
				e.Sitemap.AddFlow(f)
				e.Audit.Submit(f)
			}
		case msg.FindingRaised:
			if v.Finding != nil {
				e.Sitemap.AddIssue(v.Finding.URL)
			}
		}
	})
	e.addStop(stop)
}

func (e *Engine) addStop(f func()) {
	e.mu.Lock()
	e.stops = append(e.stops, f)
	e.mu.Unlock()
}

// RecordFlow saves a tool-generated flow and announces it, so it reaches
// the Logger, Sitemap and passive scanner like proxy traffic.
func (e *Engine) RecordFlow(f *model.Flow) {
	if f == nil {
		return
	}
	if f.ID == "" {
		f.ID = proxy.NewID()
	}
	if err := e.Store.SaveFlow(context.Background(), f); err != nil {
		e.logf("engine: flow %s was not saved: %v", f.ID, err)
	}
	e.Bus.Publish(msg.FlowCompleted{Flow: f})
}

// RecordFrame saves a WebSocket frame sent or received by a tool and announces
// it, like the frames the proxy relays.
func (e *Engine) RecordFrame(m *model.WSMessage) {
	if err := e.Store.SaveWSMessage(context.Background(), m); err != nil {
		e.logf("engine: websocket frame %s was not saved: %v", m.ID, err)
	}
	e.Bus.Publish(msg.WSFrame{Msg: m})
}

// SetMatchReplaceRules validates, installs and persists rules.
func (e *Engine) SetMatchReplaceRules(ctx context.Context, rules []matchreplace.Rule) error {
	if err := e.MatchReplace.Set(rules); err != nil {
		return err
	}
	s, err := matchreplace.Marshal(rules)
	if err != nil {
		return err
	}
	return e.Store.SaveSetting(ctx, KeyMatchReplace, s)
}

// SetSessionRules validates, installs and persists session rules.
func (e *Engine) SetSessionRules(ctx context.Context, rules []session.Rule) error {
	if err := e.Sessions.Set(rules); err != nil {
		return err
	}
	s, err := session.Marshal(rules)
	if err != nil {
		return err
	}
	return e.Store.SaveSetting(ctx, KeySessions, s)
}

// SetProxyOptions validates and applies proxy options and persists those that
// changed. The others may come from the command line, which only holds for
// this run.
func (e *Engine) SetProxyOptions(ctx context.Context, o proxy.Options) error {
	before := e.Proxy.Options()
	if err := e.Proxy.SetOptions(o); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if o.EnableHTTP2 != before.EnableHTTP2 {
		e.saved.EnableHTTP2 = o.EnableHTTP2
	}
	if o.UpstreamProxy != before.UpstreamProxy {
		e.saved.UpstreamProxy = o.UpstreamProxy
	}
	if !slices.Equal(o.PassThrough, before.PassThrough) {
		e.saved.PassThrough = o.PassThrough
	}
	b, err := json.Marshal(e.saved)
	if err != nil {
		return err
	}
	return e.Store.SaveSetting(ctx, KeyProxyOptions, string(b))
}

// SetAuditOptions applies and persists passive-scanner options.
func (e *Engine) SetAuditOptions(ctx context.Context, o AuditOptions) error {
	e.Audit.SetEnabled(o.Enabled)
	e.Audit.SetInScopeOnly(o.InScopeOnly)
	b, _ := json.Marshal(o)
	return e.Store.SaveSetting(ctx, KeyAudit, string(b))
}

// AuditOptions returns the scanner's current options.
func (e *Engine) AuditOptions() AuditOptions {
	return AuditOptions{Enabled: e.Audit.Enabled(), InScopeOnly: e.Audit.InScopeOnly()}
}

// ClearHistory deletes stored flows and resets the in-memory views. Findings
// are kept, so they are counted again.
func (e *Engine) ClearHistory(ctx context.Context) error {
	err := e.Store.ClearFlows(ctx)
	if err != nil && !errors.Is(err, store.ErrNotCompacted) {
		return err
	}
	e.Sitemap.Clear()
	e.Logger.Clear()
	e.seedIssues(ctx)
	return err
}

// RunExtensionAction runs an extension's palette action on a flow.
func (e *Engine) RunExtensionAction(extName, action string, f *model.Flow) (string, error) {
	for _, x := range e.Ext.Extensions() {
		if x.Name == extName {
			return x.RunAction(action, f)
		}
	}
	return "", fmt.Errorf("extension %q not loaded", extName)
}

// ErrHostNotNamed is returned for an attack on a host that is in scope only
// because everything is.
var ErrHostNotNamed = errors.New("the fuzzer needs a scope rule for this host; a rule for every host does not count")

// ErrAttackRunning is returned when an attack is started during another one.
var ErrAttackRunning = errors.New("another attack is still running")

// maxFuzzResponse bounds the response bytes read per fuzzer request.
const maxFuzzResponse = 1 << 20

// CheckFuzzTarget reports why target may not be attacked, or nil.
func (e *Engine) CheckFuzzTarget(target string) error {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("bad URL %q", target)
	}
	if !e.Scope.NamesHost(u) {
		return fmt.Errorf("%s: %w", u.Host, ErrHostNotNamed)
	}
	return nil
}

// StartFuzz starts an attack; cfg says nothing about scope because every request
// and redirect must go to a host that a scope rule names, without exception.
// One attack runs at a time, and Close ends it.
func (e *Engine) StartFuzz(cfg fuzzer.Config, http2 bool) (*fuzzer.Attack, error) {
	if cfg.Template == nil {
		return nil, errors.New("no position is marked")
	}
	if err := e.CheckFuzzTarget(cfg.Template.Baseline().URL); err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, errors.New("the engine is closed")
	}
	if e.attack != nil && e.attack.Status().State.Active() {
		return nil, ErrAttackRunning
	}
	send := func(ctx context.Context, edits repeater.Edits) (*repeater.Result, error) {
		return e.Repeater.Probe(ctx, edits, model.SourceFuzzer, http2, maxFuzzResponse, e.Scope.NamesHost)
	}
	a, err := fuzzer.Start(context.Background(), send, cfg)
	if err != nil {
		return nil, err
	}
	e.attack = a
	return a, nil
}

// stopFuzz ends the running attack and refuses new ones.
func (e *Engine) stopFuzz() {
	e.mu.Lock()
	e.closed = true
	a := e.attack
	e.mu.Unlock()
	if a != nil {
		a.Stop()
	}
}

// Close stops background work and closes the bus. It does not close the
// store.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		e.stopFuzz()
		e.Proxy.Close()
		e.mu.Lock()
		stops := e.stops
		e.stops = nil
		e.mu.Unlock()
		for _, s := range stops {
			s()
		}
		e.Audit.Close()
		e.Bus.Close()
	})
}
