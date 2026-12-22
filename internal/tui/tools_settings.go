package tui

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/matchreplace"
	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/workspace"
)

// settingsView holds Match & Replace, proxy/scanner options and loaded
// extensions on three tabs.
type settingsView struct {
	toolBase
	eng    *engine.Engine
	tab    int // 0 rules, 1 options, 2 extensions
	cursor int
	input  textinput.Model
	// editing: what the input edits ("rule", "passthrough", "upstream").
	editing string
	err     string
}

var settingsTabs = []string{"Match & Replace", "Options", "Extensions"}

func newSettingsView(eng *engine.Engine, id string, tab int) *settingsView {
	in := textinput.New()
	return &settingsView{toolBase: toolBase{id: id}, eng: eng, tab: tab, input: in}
}

func (v *settingsView) Title() string { return settingsTabs[v.tab] }
func (v *settingsView) HelpText() string {
	if v.editing != "" {
		return "enter: save  esc: cancel"
	}
	switch v.tab {
	case 0:
		return "tab: next tab  a: add rule  space: toggle  d: delete  j/k: move"
	case 1:
		return "tab: next tab  space/enter: toggle or edit  j/k: move"
	}
	return "tab: next tab  j/k: move"
}
func (v *settingsView) IsEditing() bool { return v.editing != "" }

const ruleFormHelp = "part | match | replace | regex(y/n) | comment   (\\| is a literal |)   parts: req-header req-body req-url resp-header resp-body"

var partAliases = map[string]matchreplace.Part{
	"req-header": matchreplace.RequestHeader, "req-body": matchreplace.RequestBody, "req-url": matchreplace.RequestURL,
	"resp-header": matchreplace.ResponseHeader, "resp-body": matchreplace.ResponseBody,
}

// parseRuleForm parses "part | match | replace | y | comment", where \| is a
// literal "|".
func parseRuleForm(s string) (matchreplace.Rule, error) {
	const pipe = "\x00" // stands in for an escaped "|", which a regex may need
	f := strings.Split(strings.ReplaceAll(s, `\|`, pipe), "|")
	for i := range f {
		f[i] = strings.ReplaceAll(strings.TrimSpace(f[i]), pipe, "|")
	}
	if len(f) < 3 {
		return matchreplace.Rule{}, fmt.Errorf("need at least: part | match | replace")
	}
	part, ok := partAliases[f[0]]
	if !ok {
		part = matchreplace.Part(f[0])
	}
	r := matchreplace.Rule{Enabled: true, Part: part, Match: f[1], Replace: f[2]}
	if len(f) > 3 {
		r.Regex = strings.HasPrefix(strings.ToLower(f[3]), "y")
	}
	if len(f) > 4 {
		r.Comment = f[4]
	}
	return r, nil
}

type optionRow struct {
	label string
	value string
	act   func(v *settingsView) tea.Cmd
}

func (v *settingsView) options() []optionRow {
	if v.eng == nil {
		return nil
	}
	o := v.eng.Proxy.Options()
	ao := v.eng.AuditOptions()
	onOff := func(b bool) string {
		if b {
			return stOK.Render("on")
		}
		return stMuted.Render("off")
	}
	respSvc, _ := v.eng.Proxy.ResponseInterceptService().(*intercept.ResponseMatcher)
	respOn := respSvc.Active()
	return []optionRow{
		{"HTTP/2 to clients (ALPN h2)", onOff(o.EnableHTTP2), func(v *settingsView) tea.Cmd {
			o.EnableHTTP2 = !o.EnableHTTP2
			return v.saveProxy(o)
		}},
		{"Intercept responses", onOff(respOn), func(v *settingsView) tea.Cmd {
			if !respOn {
				v.eng.Proxy.SetResponseInterceptService(intercept.NewResponseMatcher([]intercept.ResponseRule{{Allow: true, Host: regexp.MustCompile(".*")}}))
				return toast("● Response intercept ON — responses pause in 4 Intercept")
			}
			v.eng.Proxy.SetResponseInterceptService(intercept.NewResponseMatcher(nil))
			return toast("○ Response intercept OFF")
		}},
		{"Passive scanner", onOff(ao.Enabled), func(v *settingsView) tea.Cmd {
			ao.Enabled = !ao.Enabled
			return v.saveAudit(ao)
		}},
		{"Scan in-scope traffic only", onOff(ao.InScopeOnly), func(v *settingsView) tea.Cmd {
			ao.InScopeOnly = !ao.InScopeOnly
			return v.saveAudit(ao)
		}},
		{"TLS pass-through hosts", strings.Join(o.PassThrough, ", "), func(v *settingsView) tea.Cmd {
			return v.edit("passthrough", strings.Join(o.PassThrough, ", "), "*.apple.com, pinned.example.com")
		}},
		{"Upstream proxy", redactURL(o.UpstreamProxy), func(v *settingsView) tea.Cmd {
			return v.edit("upstream", o.UpstreamProxy, "socks5://127.0.0.1:9050 or http://user:pass@host:3128")
		}},
		{"Verify server certificates", onOff(!o.InsecureUpstream), func(v *settingsView) tea.Cmd {
			o.InsecureUpstream = !o.InsecureUpstream
			v.saveProxy(o)
			if v.err != "" {
				return nil
			}
			if o.InsecureUpstream {
				return toast("● Server certificates are NOT verified for this run")
			}
			return toast("✓ Server certificates are verified")
		}},
		{"Client certificates", clientCertHosts(o.ClientCerts), func(*settingsView) tea.Cmd {
			return toast("Start with --client-cert host=cert.pem,key.pem to add one")
		}},
	}
}

func clientCertHosts(certs []proxy.ClientCert) string {
	hosts := make([]string, len(certs))
	for i, c := range certs {
		hosts[i] = sanitizeForTUI(c.Host)
	}
	return strings.Join(hosts, ", ")
}

func (v *settingsView) edit(kind, value, placeholder string) tea.Cmd {
	v.editing = kind
	v.err = ""
	v.input.SetValue(value)
	v.input.Placeholder = placeholder
	v.input.Prompt = "> "
	v.input.SetWidth(max(20, v.width-4))
	return v.input.Focus()
}

func (v *settingsView) saveProxy(o proxy.Options) tea.Cmd {
	if err := v.eng.SetProxyOptions(bg(), o); err != nil {
		v.err = err.Error()
		return nil
	}
	v.err = ""
	return toast("✓ Proxy options saved")
}

func (v *settingsView) saveAudit(o engine.AuditOptions) tea.Cmd {
	if err := v.eng.SetAuditOptions(bg(), o); err != nil {
		v.err = err.Error()
		return nil
	}
	v.err = ""
	return nil
}

// redactURL hides the password in a proxy URL.
func redactURL(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Redacted()
	}
	return s
}

func (v *settingsView) rowCount() int {
	if v.eng == nil {
		return 0
	}
	switch v.tab {
	case 0:
		return len(v.eng.MatchReplace.Rules())
	case 1:
		return len(v.options())
	}
	return len(v.eng.Ext.Extensions())
}

func (v *settingsView) Update(m tea.Msg) (workspace.View, tea.Cmd) {
	if v.eng == nil {
		return v, nil
	}
	switch e := m.(type) {
	case tea.PasteMsg:
		if v.editing != "" {
			var cmd tea.Cmd
			v.input, cmd = v.input.Update(m)
			return v, cmd
		}
	case tea.KeyPressMsg:
		k := e.String()
		if v.editing != "" {
			switch k {
			case "esc":
				v.editing = ""
				v.input.Blur()
			case "enter":
				cmd := v.commit()
				if v.err == "" {
					v.editing = ""
					v.input.Blur()
				}
				return v, cmd
			default:
				var cmd tea.Cmd
				v.input, cmd = v.input.Update(e)
				return v, cmd
			}
			return v, nil
		}
		if c, ok := moveCursor(k, v.cursor, v.rowCount(), 5); ok {
			v.cursor = c
			return v, nil
		}
		switch k {
		case "tab":
			v.tab = (v.tab + 1) % len(settingsTabs)
			v.cursor, v.err = 0, ""
		case "shift+tab":
			v.tab = (v.tab + len(settingsTabs) - 1) % len(settingsTabs)
			v.cursor, v.err = 0, ""
		}
		switch v.tab {
		case 0:
			rules := v.eng.MatchReplace.Rules()
			switch k {
			case "a":
				return v, v.edit("rule", "", ruleFormHelp)
			case "space", "d":
				if len(rules) == 0 {
					return v, nil
				}
				if k == "space" {
					rules[v.cursor].Enabled = !rules[v.cursor].Enabled
				} else {
					rules = append(rules[:v.cursor], rules[v.cursor+1:]...)
				}
				return v, v.saveRules(rules)
			}
		case 1:
			if k == "space" || k == "enter" {
				opts := v.options()
				if v.cursor < len(opts) {
					return v, opts[v.cursor].act(v)
				}
			}
		}
	}
	return v, nil
}

func (v *settingsView) saveRules(rules []matchreplace.Rule) tea.Cmd {
	if err := v.eng.SetMatchReplaceRules(bg(), rules); err != nil {
		v.err = err.Error()
		return nil
	}
	v.err = ""
	v.cursor = clampCursor(v.cursor, len(rules))
	return nil
}

func (v *settingsView) commit() tea.Cmd {
	val := strings.TrimSpace(v.input.Value())
	switch v.editing {
	case "rule":
		r, err := parseRuleForm(val)
		if err != nil {
			v.err = err.Error()
			return nil
		}
		cmd := v.saveRules(append(v.eng.MatchReplace.Rules(), r))
		if v.err == "" {
			return tea.Batch(cmd, toast("✓ Rule added"))
		}
		return cmd
	case "passthrough":
		o := v.eng.Proxy.Options()
		o.PassThrough = nil
		for _, p := range strings.Split(val, ",") {
			if p = strings.TrimSpace(p); p != "" {
				o.PassThrough = append(o.PassThrough, p)
			}
		}
		return v.saveProxy(o)
	case "upstream":
		o := v.eng.Proxy.Options()
		o.UpstreamProxy = val
		return v.saveProxy(o)
	}
	return nil
}

func (v *settingsView) View() string {
	var tabs []string
	for i, t := range settingsTabs {
		if i == v.tab {
			tabs = append(tabs, stSel.Render(" "+t+" "))
		} else {
			tabs = append(tabs, stMuted.Render(" "+t+" "))
		}
	}
	head := strings.Join(tabs, " ")
	if v.eng == nil {
		return head + "\n" + stMuted.Render("Settings need the engine.")
	}
	var body string
	switch v.tab {
	case 0:
		rules := v.eng.MatchReplace.Rules()
		lines := make([]string, len(rules))
		for i, r := range rules {
			box := "[ ]"
			if r.Enabled {
				box = "[x]"
			}
			kind := "lit"
			if r.Regex {
				kind = "re"
			}
			lines[i] = fmt.Sprintf("%s %-15s %-3s %q → %q  %s", box, r.Part, kind, r.Match, r.Replace, stMuted.Render(sanitizeForTUI(r.Comment)))
		}
		body = stMuted.Render("Rules rewrite traffic in the proxy (header rules use \"Name: value\" lines; empty match adds a header).") + "\n"
		if len(lines) == 0 {
			body += stMuted.Render("No rules. Press a to add one, e.g.  req-header |  | X-Bug-Bounty: me")
		} else {
			body += renderRows(lines, v.cursor, max(3, v.height-6), v.width)
		}
	case 1:
		opts := v.options()
		lines := make([]string, len(opts))
		for i, o := range opts {
			val := o.value
			if val == "" {
				val = stMuted.Render("(none)")
			}
			lines[i] = fmt.Sprintf("%-30s %s", o.label, val)
		}
		body = renderRows(lines, v.cursor, max(3, v.height-6), v.width)
	case 2:
		exts := v.eng.Ext.Extensions()
		var b strings.Builder
		if len(exts) == 0 {
			b.WriteString(stMuted.Render("No extensions loaded. Put *.star files in ~/.config/ouroboros/extensions/ and restart.") + "\n")
		}
		for i, x := range exts {
			var hooks []string
			for _, h := range []string{"on_request", "on_response", "passive_check"} {
				if x.Has(h) {
					hooks = append(hooks, h)
				}
			}
			line := fmt.Sprintf("%s  %s  %s", stHeader.Render(sanitizeForTUI(x.Name)), stMuted.Render(strings.Join(hooks, ", ")), stMuted.Render(strings.Join(x.Actions(), ", ")))
			if i == v.cursor {
				line = stSel.Render(line)
			}
			b.WriteString(line + "\n")
		}
		for _, err := range v.eng.ExtErrors {
			b.WriteString(stErr.Render(sanitizeForTUI(err.Error())) + "\n")
		}
		if logs := v.eng.Ext.Logs(); len(logs) > 0 {
			b.WriteString("\n" + stHeader.Render("Log") + "\n")
			if len(logs) > 10 {
				logs = logs[len(logs)-10:]
			}
			for _, l := range logs {
				b.WriteString(stMuted.Render(sanitizeForTUI(l)) + "\n")
			}
		}
		body = b.String()
	}
	out := head + "\n" + body
	if v.editing != "" {
		out += "\n" + v.input.View()
		if v.editing == "rule" {
			out += "\n" + stMuted.Render(ruleFormHelp)
		}
	}
	if v.err != "" {
		out += "\n" + stErr.Render(sanitizeForTUI(v.err))
	}
	return out
}
