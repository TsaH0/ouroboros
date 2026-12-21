package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/TsaH0/ouroboros/internal/blob"
	"github.com/TsaH0/ouroboros/internal/httpenc"
)

// Triage categories, in the order they are reported.
const (
	CatInjection       = "injection"
	CatRiskyParams     = "risky_params"
	CatServerErrors    = "server_errors"
	CatAuth            = "auth"
	CatSensitivePaths  = "sensitive_paths"
	CatSecurityHeaders = "security_headers"
)

var allCategories = []string{CatInjection, CatRiskyParams, CatServerErrors, CatAuth, CatSensitivePaths, CatSecurityHeaders}

// payloadSignature matches attack payloads already present in captured
// traffic — evidence of the hunter's own probes or of reflected input worth a
// second look. Needles are lowercase and matched against the URL-decoded URL
// and the start of the request body.
type payloadSignature struct {
	label  string
	needle string
}

var injectionSignatures = []payloadSignature{
	{"SQL_INJECTION", "union select"},
	{"SQL_INJECTION", "union all select"},
	{"SQL_INJECTION", "' or '1'='1"},
	{"SQL_INJECTION", "' or 1=1"},
	{"SQL_INJECTION", "sleep("},
	{"SQL_INJECTION", "waitfor delay"},
	{"XSS", "<script"},
	{"XSS", "javascript:"},
	{"XSS", "onerror="},
	{"XSS", "onload="},
	{"XSS", "<svg"},
	{"SSRF", "169.254.169.254"},
	{"SSRF", "metadata.google.internal"},
	{"SSRF", "://localhost"},
	{"SSRF", "://127.0.0.1"},
	{"SSRF", "://0.0.0.0"},
	{"SSRF", "file://"},
	{"PATH_TRAVERSAL", "../"},
	{"PATH_TRAVERSAL", "..\\"},
	{"PATH_TRAVERSAL", "/etc/passwd"},
	{"PATH_TRAVERSAL", "win.ini"},
	{"TEMPLATE_INJECTION", "{{7*7}}"},
	{"TEMPLATE_INJECTION", "${7*7}"},
	{"COMMAND_INJECTION", ";id"},
	{"COMMAND_INJECTION", "|id"},
	{"COMMAND_INJECTION", "$(id)"},
	{"COMMAND_INJECTION", "`id`"},
}

// paramRisk classifies parameter names by the bug class they commonly lead to.
type paramRisk struct {
	label string
	names []string
}

var paramRisks = []paramRisk{
	{"OPEN_REDIRECT_OR_SSRF", []string{"redirect", "redirect_uri", "redirect_url", "url", "uri", "next", "return", "return_to", "returnurl", "callback", "dest", "destination", "continue", "target", "webhook", "feed", "image_url"}},
	{"IDOR_CANDIDATE", []string{"id", "uid", "user", "user_id", "userid", "account", "account_id", "order", "order_id", "invoice", "invoice_id", "doc", "document_id", "profile_id", "org_id", "team_id", "customer_id"}},
	{"PRIVILEGE_ESCALATION", []string{"admin", "is_admin", "isadmin", "role", "roles", "privilege", "permissions", "group", "access_level", "debug"}},
	{"CREDENTIAL_OR_SECRET", []string{"token", "access_token", "id_token", "secret", "key", "api_key", "apikey", "password", "passwd", "session", "sessionid", "auth"}},
	{"FILE_INCLUSION", []string{"file", "filename", "path", "filepath", "dir", "folder", "template", "include", "page", "doc_path", "download"}},
	{"COMMAND_EXECUTION", []string{"cmd", "exec", "command", "run", "shell", "ping", "query_exec"}},
}

var paramRiskIndex = func() map[string]string {
	m := map[string]string{}
	for _, r := range paramRisks {
		for _, n := range r.names {
			m[n] = r.label
		}
	}
	return m
}()

func classifyParam(name string) string {
	lower := strings.ToLower(name)
	if r := paramRiskIndex[lower]; r != "" {
		return r
	}
	if idx := strings.LastIndexByte(lower, '.'); idx >= 0 {
		return paramRiskIndex[lower[idx+1:]]
	}
	return ""
}

var sensitivePathSignatures = []payloadSignature{
	{"SOURCE_CONTROL", "/.git"},
	{"SOURCE_CONTROL", "/.svn"},
	{"SECRETS_FILE", "/.env"},
	{"SPRING_ACTUATOR", "/actuator"},
	{"API_DOCS", "swagger"},
	{"API_DOCS", "openapi"},
	{"API_DOCS", "/api-docs"},
	{"GRAPHQL", "/graphql"},
	{"METRICS", "/metrics"},
	{"DEBUG", "/debug"},
	{"DEBUG", "phpinfo"},
	{"DEBUG", "/server-status"},
	{"BACKUP_FILE", ".bak"},
	{"BACKUP_FILE", ".sql"},
	{"BACKUP_FILE", ".zip"},
	{"ADMIN_PANEL", "/admin"},
	{"ADMIN_PANEL", "/wp-admin"},
	{"CONFIG", "/config"},
	{"CONFIG", "web.config"},
}

// Param is one request parameter observed in a flow.
type Param struct {
	Name     string `json:"name"`
	Location string `json:"location" jsonschema:"query, form or json"`
	Risk     string `json:"risk,omitempty" jsonschema:"bug class this parameter name commonly leads to"`
}

// Finding is one flow flagged by triage.
type Finding struct {
	FlowID     string   `json:"flow_id"`
	Method     string   `json:"method"`
	Host       string   `json:"host"`
	URL        string   `json:"url"`
	Status     int      `json:"status"`
	Scope      string   `json:"scope"`
	Labels     []string `json:"labels" jsonschema:"what matched, e.g. SQL_INJECTION or IDOR_CANDIDATE"`
	Evidence   []string `json:"evidence" jsonschema:"where it matched, e.g. url:union select or param:user_id"`
	Snippet    string   `json:"snippet,omitempty" jsonschema:"start of the response body (server_errors only)"`
	CapturedAt string   `json:"captured_at"`
}

// scannedFlow is the bounded projection used for classification.
type scannedFlow struct {
	FlowSummary
	reqHeaders  map[string][]string
	respHeaders map[string][]string
	bodySample  []byte
	respSnippet string
}

func (d *DB) scanFlows(ctx context.Context, filter FlowFilter, bodySample int) ([]scannedFlow, bool, error) {
	db, err := d.conn()
	if err != nil {
		return nil, false, err
	}
	var w where
	if err := filter.apply(&w); err != nil {
		return nil, false, err
	}
	// Bodies are stored compressed, and may have been sent compressed too, so
	// the sample is cut after decoding.
	rows, err := db.QueryContext(ctx, `SELECT `+flowSummaryCols+`, COALESCE(req_headers,''), COALESCE(resp_headers,''),
		COALESCE(b.codec,'none'), b.req_body, CASE WHEN resp_status >= 500 THEN b.resp_body END
		FROM flows LEFT JOIN flow_bodies b ON b.flow_id = flows.id WHERE `+w.sql()+` ORDER BY start_time DESC LIMIT ?`,
		append(w.args, scanCap+1)...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []scannedFlow
	for rows.Next() {
		var s scannedFlow
		var hdr, respHdr, codec string
		var reqBody, snippet []byte
		if err := rows.Scan(&s.ID, &s.Method, &s.Host, &s.URL, &s.Status, &s.Scope, &s.State,
			&s.DurationMS, &s.ReqBytes, &s.RespBytes, &s.CapturedAt, &hdr, &respHdr, &codec, &reqBody, &snippet); err != nil {
			return nil, false, err
		}
		if reqBody, err = blob.Decode(codec, reqBody); err != nil {
			return nil, false, err
		}
		if snippet, err = blob.Decode(codec, snippet); err != nil {
			return nil, false, err
		}
		s.reqHeaders = decodeHeaders(hdr)
		s.respHeaders = decodeHeaders(respHdr)
		reqBody = httpenc.Text(s.reqHeaders, reqBody, bodySample)
		s.bodySample = reqBody[:min(len(reqBody), bodySample)]
		snippet = httpenc.Text(s.respHeaders, snippet, 300)
		snippet = snippet[:min(len(snippet), 300)]
		s.respSnippet = strings.ToValidUTF8(string(snippet), "�")
		out = append(out, s)
	}
	capped := len(out) > scanCap
	if capped {
		out = out[:scanCap]
	}
	return out, capped, rows.Err()
}

func headerValue(h map[string][]string, name string) string {
	for k, vs := range h {
		if strings.EqualFold(k, name) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

// extractParams returns query, form and top-level JSON body parameters.
func extractParams(rawURL string, headers map[string][]string, body []byte) []Param {
	var out []Param
	seen := map[string]bool{}
	add := func(name, loc string) {
		if name == "" || seen[loc+"\x00"+name] {
			return
		}
		seen[loc+"\x00"+name] = true
		out = append(out, Param{Name: name, Location: loc, Risk: classifyParam(name)})
	}
	if i := strings.IndexByte(rawURL, '?'); i >= 0 {
		if q, err := url.ParseQuery(rawURL[i+1:]); err == nil || len(q) > 0 {
			for k := range q {
				add(k, "query")
			}
		}
	}
	if len(body) > 0 {
		ct, _, _ := mime.ParseMediaType(headerValue(headers, "Content-Type"))
		switch {
		case ct == "application/x-www-form-urlencoded":
			if q, err := url.ParseQuery(string(body)); err == nil || len(q) > 0 {
				for k := range q {
					add(k, "form")
				}
			}
		case ct == "application/json" || strings.HasSuffix(ct, "+json"):
			var walkJSON func(raw []byte, prefix string, depth int)
			walkJSON = func(raw []byte, prefix string, depth int) {
				if depth > 4 {
					return
				}
				var obj map[string]json.RawMessage
				if json.Unmarshal(raw, &obj) != nil {
					return
				}
				for k, v := range obj {
					full := k
					if prefix != "" {
						full = prefix + "." + k
					}
					add(full, "json")
					trimmed := strings.TrimSpace(string(v))
					if strings.HasPrefix(trimmed, "{") {
						walkJSON(v, full, depth+1)
					}
				}
			}
			walkJSON(body, "", 0)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// classify returns the findings for a flow, keyed by category.
func classify(s scannedFlow) map[string]*Finding {
	res := map[string]*Finding{}
	hit := func(cat, label, evidence string) {
		f, ok := res[cat]
		if !ok {
			f = &Finding{FlowID: s.ID, Method: s.Method, Host: s.Host, URL: s.URL, Status: s.Status, Scope: s.Scope, CapturedAt: s.CapturedAt}
			res[cat] = f
		}
		if !containsStr(f.Labels, label) {
			f.Labels = append(f.Labels, label)
		}
		if !containsStr(f.Evidence, evidence) && len(f.Evidence) < 8 {
			f.Evidence = append(f.Evidence, evidence)
		}
	}

	lowerURL := strings.ToLower(s.URL)
	decodedURL := lowerURL
	if u, err := url.QueryUnescape(strings.ReplaceAll(lowerURL, "+", "%20")); err == nil {
		decodedURL = u
	}
	lowerBody := strings.ToLower(string(s.bodySample))

	for _, sig := range injectionSignatures {
		if strings.Contains(decodedURL, sig.needle) {
			hit(CatInjection, sig.label, "url:"+sig.needle)
		}
		if strings.Contains(lowerBody, sig.needle) {
			hit(CatInjection, sig.label, "body:"+sig.needle)
		}
	}

	for _, p := range extractParams(s.URL, s.reqHeaders, s.bodySample) {
		if p.Risk == "" {
			continue
		}
		label := p.Risk
		if label == "CREDENTIAL_OR_SECRET" {
			// Credentials in a body are expected; in a URL they leak via
			// logs, history and Referer.
			if p.Location != "query" {
				continue
			}
			label = "SECRET_IN_URL"
		}
		hit(CatRiskyParams, label, p.Location+":"+p.Name)
	}

	if s.Status >= 500 {
		hit(CatServerErrors, fmt.Sprintf("HTTP_%d", s.Status), "status")
		res[CatServerErrors].Snippet = s.respSnippet
	}

	switch {
	case s.Status == 401:
		hit(CatAuth, "UNAUTHORIZED", "status:401")
	case s.Status == 403:
		hit(CatAuth, "FORBIDDEN", "status:403")
	}
	if headerValue(s.reqHeaders, "Authorization") != "" {
		hit(CatAuth, "AUTHENTICATED_REQUEST", "header:authorization")
	}

	path := strings.ToLower(stripQuery(s.URL))
	for _, sig := range sensitivePathSignatures {
		if strings.Contains(path, sig.needle) {
			hit(CatSensitivePaths, sig.label, "path:"+sig.needle)
		}
	}

	// Security header / CORS / cookie hygiene checks on responses.
	if len(s.respHeaders) > 0 {
		acao := strings.TrimSpace(headerValue(s.respHeaders, "Access-Control-Allow-Origin"))
		acac := strings.EqualFold(strings.TrimSpace(headerValue(s.respHeaders, "Access-Control-Allow-Credentials")), "true")
		origin := strings.TrimSpace(headerValue(s.reqHeaders, "Origin"))
		if acao == "*" && acac {
			hit(CatSecurityHeaders, "CORS_CREDENTIALS_WILDCARD", "acao:*+acac:true")
		} else if acac && origin != "" && strings.EqualFold(acao, origin) {
			hit(CatSecurityHeaders, "CORS_REFLECTED_ORIGIN", "acao:"+acao)
		}
		for k, vs := range s.respHeaders {
			if strings.EqualFold(k, "Set-Cookie") {
				for _, c := range vs {
					cookie, err := http.ParseSetCookie(c)
					if err != nil {
						continue
					}
					if !cookie.HttpOnly {
						hit(CatSecurityHeaders, "COOKIE_NO_HTTPONLY", "set-cookie")
					}
					if strings.HasPrefix(lowerURL, "https://") && !cookie.Secure {
						hit(CatSecurityHeaders, "COOKIE_NO_SECURE", "set-cookie")
					}
				}
			}
		}
		if xpb := strings.TrimSpace(headerValue(s.respHeaders, "X-Powered-By")); xpb != "" {
			hit(CatSecurityHeaders, "TECH_BANNER", "x-powered-by:"+xpb)
		}
	}
	return res
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// TriageResult is the outcome of one triage category.
type TriageResult struct {
	Category     string    `json:"category"`
	Scanned      int       `json:"scanned_flows"`
	ScanCapped   bool      `json:"scan_capped" jsonschema:"true when only the newest flows were scanned; narrow with host/scope filters"`
	TotalMatches int       `json:"total_matches"`
	Findings     []Finding `json:"findings"`
}

// Triage runs one category over the newest flows matching filter.
func (d *DB) Triage(ctx context.Context, category string, filter FlowFilter, limit int) (*TriageResult, error) {
	if !containsStr(allCategories, category) {
		return nil, fmt.Errorf("category must be one of %s, got %q", strings.Join(allCategories, ", "), category)
	}
	flows, capped, err := d.scanFlows(ctx, filter, 4096)
	if err != nil {
		return nil, err
	}
	out := &TriageResult{Category: category, Scanned: len(flows), ScanCapped: capped, Findings: []Finding{}}
	limit = clampLimit(limit)
	for _, s := range flows {
		f, ok := classify(s)[category]
		if !ok {
			continue
		}
		out.TotalMatches++
		if len(out.Findings) < limit {
			out.Findings = append(out.Findings, *f)
		}
	}
	return out, nil
}

// CategorySummary counts one category and gives example flows to drill into.
type CategorySummary struct {
	Category   string         `json:"category"`
	Matches    int            `json:"matches"`
	Labels     map[string]int `json:"labels"`
	ExampleIDs []string       `json:"example_flow_ids"`
}

// TriageSummary is the layer-3 overview across every category.
type TriageSummary struct {
	Scanned    int               `json:"scanned_flows"`
	ScanCapped bool              `json:"scan_capped"`
	Categories []CategorySummary `json:"categories"`
}

// TriageSummary runs every category in a single pass.
func (d *DB) TriageSummary(ctx context.Context, filter FlowFilter) (*TriageSummary, error) {
	flows, capped, err := d.scanFlows(ctx, filter, 4096)
	if err != nil {
		return nil, err
	}
	sums := map[string]*CategorySummary{}
	for _, c := range allCategories {
		sums[c] = &CategorySummary{Category: c, Labels: map[string]int{}, ExampleIDs: []string{}}
	}
	for _, s := range flows {
		for cat, f := range classify(s) {
			cs := sums[cat]
			cs.Matches++
			for _, l := range f.Labels {
				cs.Labels[l]++
			}
			if len(cs.ExampleIDs) < 5 {
				cs.ExampleIDs = append(cs.ExampleIDs, f.FlowID)
			}
		}
	}
	out := &TriageSummary{Scanned: len(flows), ScanCapped: capped}
	for _, c := range allCategories {
		out.Categories = append(out.Categories, *sums[c])
	}
	return out, nil
}

// ParamGroup is the parameter set observed for one endpoint.
type ParamGroup struct {
	Host        string  `json:"host"`
	Method      string  `json:"method"`
	Path        string  `json:"path"`
	Params      []Param `json:"params"`
	Requests    int     `json:"requests"`
	ExampleFlow string  `json:"example_flow_id"`
}

// Parameters aggregates query/form/JSON parameter names per endpoint.
func (d *DB) Parameters(ctx context.Context, filter FlowFilter, riskyOnly bool, limit int) ([]ParamGroup, bool, error) {
	flows, capped, err := d.scanFlows(ctx, filter, 16*1024)
	if err != nil {
		return nil, false, err
	}
	type key struct{ host, method, path string }
	groups := map[key]*ParamGroup{}
	var order []key
	for _, s := range flows {
		params := extractParams(s.URL, s.reqHeaders, s.bodySample)
		if len(params) == 0 {
			continue
		}
		k := key{s.Host, s.Method, stripQuery(s.URL)}
		g, ok := groups[k]
		if !ok {
			g = &ParamGroup{Host: k.host, Method: k.method, Path: k.path, ExampleFlow: s.ID}
			groups[k] = g
			order = append(order, k)
		}
		g.Requests++
		for _, p := range params {
			if riskyOnly && p.Risk == "" {
				continue
			}
			if !containsParam(g.Params, p) {
				g.Params = append(g.Params, p)
			}
		}
	}
	out := []ParamGroup{}
	for _, k := range order {
		g := groups[k]
		if len(g.Params) == 0 {
			continue
		}
		out = append(out, *g)
		if len(out) >= clampLimit(limit) {
			break
		}
	}
	return out, capped, nil
}

func containsParam(ps []Param, p Param) bool {
	for _, x := range ps {
		if x.Name == p.Name && x.Location == p.Location {
			return true
		}
	}
	return false
}
