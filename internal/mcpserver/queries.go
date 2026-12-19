package mcpserver

import (
	"unicode/utf8"

	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/TsaH0/ouroboros/internal/blob"
	"strings"
)

// FlowFilter narrows flow listings. Zero values mean "no filter".
type FlowFilter struct {
	Host        string `json:"host,omitempty" jsonschema:"substring match on the host name"`
	Path        string `json:"path,omitempty" jsonschema:"substring match on the request URL"`
	Method      string `json:"method,omitempty" jsonschema:"exact HTTP method, e.g. POST"`
	Status      int    `json:"status,omitempty" jsonschema:"exact response status code"`
	StatusClass string `json:"status_class,omitempty" jsonschema:"one of 1xx 2xx 3xx 4xx 5xx"`
	Scope       string `json:"scope,omitempty" jsonschema:"one of in_scope out_of_scope unknown"`
	Search      string `json:"search,omitempty" jsonschema:"case-insensitive substring searched in URL, request headers and both bodies"`
}

func (f FlowFilter) apply(w *where) error {
	if f.Host != "" {
		w.add(`host LIKE ? ESCAPE '\'`, likeContains(f.Host))
	}
	if f.Path != "" {
		w.add(`req_url LIKE ? ESCAPE '\'`, likeContains(f.Path))
	}
	if f.Method != "" {
		w.add(`upper(req_method) = ?`, strings.ToUpper(f.Method))
	}
	if f.Status != 0 {
		w.add(`resp_status = ?`, f.Status)
	}
	if f.StatusClass != "" {
		c := strings.ToLower(f.StatusClass)
		if len(c) != 3 || c[0] < '1' || c[0] > '5' || c[1:] != "xx" {
			return fmt.Errorf("status_class must be one of 1xx..5xx, got %q", f.StatusClass)
		}
		lo := int(c[0]-'0') * 100
		w.add(`resp_status >= ? AND resp_status < ?`, lo, lo+100)
	}
	if f.Scope != "" {
		switch f.Scope {
		case "in_scope", "out_of_scope":
			w.add(`scope_status = ?`, f.Scope)
		case "unknown":
			w.add(`(scope_status = 'unknown' OR scope_status = '')`)
		default:
			return fmt.Errorf("scope must be in_scope, out_of_scope or unknown, got %q", f.Scope)
		}
	}
	if f.Search != "" {
		// URL and headers are plain columns; bodies are compressed and are
		// searched through the FTS5 trigram index, which needs 3+ characters.
		p := likeContains(f.Search)
		if utf8.RuneCountInString(f.Search) >= 3 {
			w.add(`(req_url LIKE ? ESCAPE '\' OR req_headers LIKE ? ESCAPE '\' OR resp_headers LIKE ? ESCAPE '\' OR flows.rowid IN (SELECT rowid FROM flows_fts WHERE flows_fts MATCH ?))`,
				p, p, p, `"`+strings.ReplaceAll(f.Search, `"`, `""`)+`"`)
		} else {
			w.add(`(req_url LIKE ? ESCAPE '\' OR req_headers LIKE ? ESCAPE '\' OR resp_headers LIKE ? ESCAPE '\')`, p, p, p)
		}
	}
	return nil
}

// FlowSummary is the compact, list-friendly view of a captured flow.
type FlowSummary struct {
	ID         string `json:"id"`
	Method     string `json:"method"`
	Host       string `json:"host"`
	URL        string `json:"url"`
	Status     int    `json:"status" jsonschema:"response status; 0 when no response was recorded"`
	Scope      string `json:"scope"`
	State      string `json:"state"`
	DurationMS int64  `json:"duration_ms"`
	ReqBytes   int64  `json:"req_bytes"`
	RespBytes  int64  `json:"resp_bytes"`
	CapturedAt string `json:"captured_at"`
}

const flowSummaryCols = `id, COALESCE(req_method,''), host, COALESCE(req_url,''),
	COALESCE(resp_status,0), scope_status, state, duration_ns/1000000,
	req_len, resp_len, start_time`

func scanFlowSummary(rows *sql.Rows) (FlowSummary, error) {
	var f FlowSummary
	err := rows.Scan(&f.ID, &f.Method, &f.Host, &f.URL, &f.Status, &f.Scope, &f.State,
		&f.DurationMS, &f.ReqBytes, &f.RespBytes, &f.CapturedAt)
	return f, err
}

// SearchFlows lists flows matching filter, newest first.
func (d *DB) SearchFlows(ctx context.Context, filter FlowFilter, limit, offset int) ([]FlowSummary, int, error) {
	db, err := d.conn()
	if err != nil {
		return nil, 0, err
	}
	var w where
	if err := filter.apply(&w); err != nil {
		return nil, 0, err
	}
	var total int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM flows WHERE `+w.sql(), w.args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args := append(w.args, clampLimit(limit), max(offset, 0))
	rows, err := db.QueryContext(ctx, `SELECT `+flowSummaryCols+` FROM flows WHERE `+w.sql()+
		` ORDER BY start_time DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []FlowSummary{}
	for rows.Next() {
		f, err := scanFlowSummary(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// Overview is the layer-1 snapshot of a project.
type Overview struct {
	DatabasePath  string         `json:"database_path"`
	TotalFlows    int            `json:"total_flows"`
	UniqueHosts   int            `json:"unique_hosts"`
	ScopeCounts   map[string]int `json:"scope_counts"`
	PendingFlows  int            `json:"pending_or_intercepted_flows"`
	Analyses      int            `json:"analyses"`
	StatusClasses map[string]int `json:"status_classes" jsonschema:"flow counts keyed by 2xx/3xx/4xx/5xx/none"`
	FirstSeen     string         `json:"first_seen,omitempty"`
	LastSeen      string         `json:"last_seen,omitempty"`
	TopHosts      []HostStats    `json:"top_hosts"`
	ScopePresets  []PresetInfo   `json:"scope_presets"`
}

// PresetInfo summarises a scope preset.
type PresetInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	RuleCount int    `json:"rule_count"`
}

// Overview returns traffic counts, status and scope breakdowns, top hosts and presets.
func (d *DB) Overview(ctx context.Context) (*Overview, error) {
	db, err := d.conn()
	if err != nil {
		return nil, err
	}
	o := &Overview{
		DatabasePath:  d.path,
		ScopeCounts:   map[string]int{},
		StatusClasses: map[string]int{},
	}
	var first, last sql.NullString
	err = db.QueryRowContext(ctx, `SELECT COUNT(*),
		COUNT(DISTINCT CASE WHEN host != '' THEN host END),
		COUNT(CASE WHEN state IN ('pending','intercepted') THEN 1 END),
		MIN(start_time), MAX(start_time)
		FROM flows`).Scan(&o.TotalFlows, &o.UniqueHosts, &o.PendingFlows, &first, &last)
	if err != nil {
		return nil, err
	}
	o.FirstSeen, o.LastSeen = first.String, last.String
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM analyses`).Scan(&o.Analyses); err != nil {
		return nil, err
	}
	if err := groupCounts(ctx, db, o.ScopeCounts, `SELECT CASE WHEN scope_status = '' THEN 'unknown' ELSE scope_status END, COUNT(*) FROM flows GROUP BY 1`); err != nil {
		return nil, err
	}
	if err := groupCounts(ctx, db, o.StatusClasses, `SELECT CASE
		WHEN resp_status >= 100 AND resp_status < 600 THEN CAST(resp_status/100 AS TEXT) || 'xx'
		ELSE 'none' END, COUNT(*) FROM flows GROUP BY 1`); err != nil {
		return nil, err
	}
	if o.TopHosts, err = d.Hosts(ctx, "", 10); err != nil {
		return nil, err
	}
	if o.ScopePresets, err = d.presets(ctx, db); err != nil {
		return nil, err
	}
	return o, nil
}

func groupCounts(ctx context.Context, db *sql.DB, dst map[string]int, query string) error {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return err
		}
		dst[k] = n
	}
	return rows.Err()
}

func (d *DB) presets(ctx context.Context, db *sql.DB) ([]PresetInfo, error) {
	rows, err := db.QueryContext(ctx, `SELECT p.id, p.name, COUNT(r.id) FROM scope_presets p
		LEFT JOIN scope_rules r ON r.preset_id = p.id GROUP BY p.id ORDER BY p.created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PresetInfo{}
	for rows.Next() {
		var p PresetInfo
		if err := rows.Scan(&p.ID, &p.Name, &p.RuleCount); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// HostStats aggregates traffic per host.
type HostStats struct {
	Host         string `json:"host"`
	Flows        int    `json:"flows"`
	InScope      int    `json:"in_scope"`
	OutOfScope   int    `json:"out_of_scope"`
	ServerErrors int    `json:"server_errors"`
	AuthErrors   int    `json:"auth_errors"`
	FirstSeen    string `json:"first_seen"`
	LastSeen     string `json:"last_seen"`
}

// Hosts lists captured hosts by flow volume.
func (d *DB) Hosts(ctx context.Context, hostFilter string, limit int) ([]HostStats, error) {
	db, err := d.conn()
	if err != nil {
		return nil, err
	}
	w := where{}
	w.add(`host != ''`)
	if hostFilter != "" {
		w.add(`host LIKE ? ESCAPE '\'`, likeContains(hostFilter))
	}
	rows, err := db.QueryContext(ctx, `SELECT host, COUNT(*),
		COUNT(CASE WHEN scope_status = 'in_scope' THEN 1 END),
		COUNT(CASE WHEN scope_status = 'out_of_scope' THEN 1 END),
		COUNT(CASE WHEN resp_status >= 500 THEN 1 END),
		COUNT(CASE WHEN resp_status IN (401,403) THEN 1 END),
		MIN(start_time), MAX(start_time)
		FROM flows WHERE `+w.sql()+` GROUP BY host ORDER BY COUNT(*) DESC, host LIMIT ?`,
		append(w.args, clampLimit(limit))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostStats{}
	for rows.Next() {
		var h HostStats
		if err := rows.Scan(&h.Host, &h.Flows, &h.InScope, &h.OutOfScope, &h.ServerErrors, &h.AuthErrors, &h.FirstSeen, &h.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Endpoint is a unique (host, method, path) with its observed responses.
type Endpoint struct {
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path" jsonschema:"request URL without the query string"`
	Requests    int    `json:"requests"`
	StatusCodes []int  `json:"status_codes"`
	Scope       string `json:"scope"`
	ExampleFlow string `json:"example_flow_id"`
	LastSeen    string `json:"last_seen"`
}

// Endpoints maps the observed attack surface.
func (d *DB) Endpoints(ctx context.Context, filter FlowFilter, limit int) ([]Endpoint, error) {
	db, err := d.conn()
	if err != nil {
		return nil, err
	}
	var w where
	if err := filter.apply(&w); err != nil {
		return nil, err
	}
	w.add(`COALESCE(req_method,'') != ''`)
	rows, err := db.QueryContext(ctx, `SELECT host, req_method,
		CASE instr(req_url,'?') WHEN 0 THEN req_url ELSE substr(req_url,1,instr(req_url,'?')-1) END AS ep_path,
		COUNT(*), COALESCE(GROUP_CONCAT(DISTINCT resp_status),''), MAX(scope_status), MAX(id), MAX(start_time)
		FROM flows WHERE `+w.sql()+` GROUP BY host, req_method, ep_path
		ORDER BY COUNT(*) DESC, host, ep_path LIMIT ?`, append(w.args, clampLimit(limit))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		var e Endpoint
		var codes string
		if err := rows.Scan(&e.Host, &e.Method, &e.Path, &e.Requests, &codes, &e.Scope, &e.ExampleFlow, &e.LastSeen); err != nil {
			return nil, err
		}
		e.StatusCodes = parseIntList(codes)
		out = append(out, e)
	}
	return out, rows.Err()
}

func parseIntList(s string) []int {
	out := []int{}
	for _, part := range strings.Split(s, ",") {
		var n int
		if _, err := fmt.Sscan(strings.TrimSpace(part), &n); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// rawFlow is the full row used by the inspection tools.
type rawFlow struct {
	ID, Host, Scheme, Method, URL, ReqVersion string
	ReqHeaders                                map[string][]string
	ReqBody                                   []byte
	Status                                    int
	RespVersion                               string
	RespHeaders                               map[string][]string
	RespBody                                  []byte
	Scope, State, Error, StartTime, Notes     string
	DurationMS                                int64
	Tags                                      []string
}

func (d *DB) loadFlow(ctx context.Context, idOrPrefix string) (*rawFlow, error) {
	id, err := d.resolveFlowID(ctx, idOrPrefix)
	if err != nil {
		return nil, err
	}
	db, err := d.conn()
	if err != nil {
		return nil, err
	}
	var f rawFlow
	var reqH, respH, tags, codec string
	err = db.QueryRowContext(ctx, `SELECT id, host, scheme, COALESCE(req_method,''), COALESCE(req_url,''),
		COALESCE(req_version,''), COALESCE(req_headers,''), b.req_body,
		COALESCE(resp_status,0), COALESCE(resp_version,''), COALESCE(resp_headers,''), b.resp_body,
		scope_status, state, error, start_time, duration_ns/1000000, tags, notes, COALESCE(b.codec,'none')
		FROM flows LEFT JOIN flow_bodies b ON b.flow_id = flows.id WHERE id = ?`, id).Scan(&f.ID, &f.Host, &f.Scheme, &f.Method, &f.URL,
		&f.ReqVersion, &reqH, &f.ReqBody, &f.Status, &f.RespVersion, &respH, &f.RespBody,
		&f.Scope, &f.State, &f.Error, &f.StartTime, &f.DurationMS, &tags, &f.Notes, &codec)
	if err != nil {
		return nil, err
	}
	if f.ReqBody, err = blob.Decode(codec, f.ReqBody); err != nil {
		return nil, err
	}
	if f.RespBody, err = blob.Decode(codec, f.RespBody); err != nil {
		return nil, err
	}
	f.ReqHeaders = decodeHeaders(reqH)
	f.RespHeaders = decodeHeaders(respH)
	_ = json.Unmarshal([]byte(tags), &f.Tags)
	return &f, nil
}

func decodeHeaders(s string) map[string][]string {
	h := map[string][]string{}
	if s == "" || s == "null" {
		return h
	}
	_ = json.Unmarshal([]byte(s), &h)
	return h
}

// Analysis is a stored AI analysis joined with its flow.
type Analysis struct {
	ID        string `json:"id"`
	FlowID    string `json:"flow_id,omitempty"`
	Host      string `json:"host,omitempty"`
	Method    string `json:"method,omitempty"`
	URL       string `json:"url,omitempty"`
	Kind      string `json:"kind"`
	Provider  string `json:"provider"`
	Model     string `json:"model"`
	Summary   string `json:"summary"`
	RawJSON   string `json:"raw_json,omitempty"`
	Flagged   bool   `json:"flagged" jsonschema:"summary mentions a high-severity vulnerability class"`
	CreatedAt string `json:"created_at"`
}

// flaggedTerms marks analyses whose summary names a high-impact finding.
var flaggedTerms = []string{
	"critical", "high severity", "suspicious", "sql injection", "xss", "cross-site scripting",
	"ssrf", "path traversal", "directory traversal", "remote code", "rce", "command injection",
	"privilege escalation", "authentication bypass", "idor", "account takeover",
}

func isFlagged(summary string) bool {
	s := strings.ToLower(summary)
	for _, t := range flaggedTerms {
		if strings.Contains(s, t) {
			return true
		}
	}
	return false
}

// Analyses lists stored AI analyses, optionally for one flow or only flagged ones.
func (d *DB) Analyses(ctx context.Context, flowID string, flaggedOnly, includeRaw bool, limit int) ([]Analysis, error) {
	db, err := d.conn()
	if err != nil {
		return nil, err
	}
	var w where
	if flowID != "" {
		id, err := d.resolveFlowID(ctx, flowID)
		if err != nil {
			return nil, err
		}
		w.add(`a.flow_id = ?`, id)
	}
	// Flagging is done in Go, so scan a bounded superset when filtering.
	rowLimit := clampLimit(limit)
	if flaggedOnly {
		rowLimit = scanCap
	}
	rows, err := db.QueryContext(ctx, `SELECT a.id, a.flow_id, COALESCE(f.host,''), COALESCE(f.req_method,''),
		COALESCE(f.req_url,''), a.kind, a.provider, a.model, a.summary, a.raw_json, a.created_at
		FROM analyses a LEFT JOIN flows f ON f.id = a.flow_id
		WHERE `+w.sql()+` ORDER BY a.created_at DESC LIMIT ?`, append(w.args, rowLimit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Analysis{}
	for rows.Next() {
		var a Analysis
		if err := rows.Scan(&a.ID, &a.FlowID, &a.Host, &a.Method, &a.URL, &a.Kind, &a.Provider, &a.Model, &a.Summary, &a.RawJSON, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.Flagged = isFlagged(a.Summary)
		if flaggedOnly && !a.Flagged {
			continue
		}
		if !includeRaw {
			a.RawJSON = ""
		}
		out = append(out, a)
		if len(out) >= clampLimit(limit) {
			break
		}
	}
	return out, rows.Err()
}

// ScopeRule is a persisted scope rule with its preset name.
type ScopeRule struct {
	ID        string `json:"id"`
	Preset    string `json:"preset"`
	Kind      string `json:"kind"`
	Pattern   string `json:"pattern"`
	MatchMode string `json:"match_mode"`
	Action    string `json:"action"`
	Enabled   bool   `json:"enabled"`
	Priority  int    `json:"priority"`
	Note      string `json:"note,omitempty"`
}

// ScopeRules lists scope rules (highest priority first) and presets.
func (d *DB) ScopeRules(ctx context.Context) ([]ScopeRule, []PresetInfo, error) {
	db, err := d.conn()
	if err != nil {
		return nil, nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT r.id, COALESCE(p.name,'Default'), r.kind, r.pattern, r.match_mode,
		r.action, r.enabled, r.priority, r.note
		FROM scope_rules r LEFT JOIN scope_presets p ON p.id = r.preset_id
		ORDER BY r.priority DESC, r.created_at`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	rules := []ScopeRule{}
	for rows.Next() {
		var r ScopeRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.Preset, &r.Kind, &r.Pattern, &r.MatchMode, &r.Action, &enabled, &r.Priority, &r.Note); err != nil {
			return nil, nil, err
		}
		r.Enabled = enabled != 0
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	presets, err := d.presets(ctx, db)
	return rules, presets, err
}

// ReconRun is a compact view of a persisted recon run for LLM agents.
type ReconRun struct {
	ID                   string   `json:"id"`
	Target               string   `json:"target"`
	CreatedAt            string   `json:"created_at"`
	HostCount            int      `json:"host_count"`
	EndpointCount        int      `json:"endpoint_count"`
	SampleHosts          []string `json:"sample_hosts,omitempty"`
	InterestingEndpoints []string `json:"interesting_endpoints,omitempty"`
	Technologies         []string `json:"technologies,omitempty"`
	Vulnerabilities      []string `json:"vulnerabilities,omitempty"`
}

type reconSummaryBlob struct {
	Target string `json:"target"`
	Hosts  []struct {
		Hostname string `json:"hostname"`
	} `json:"hosts"`
	Endpoints []struct {
		URL      string `json:"url"`
		Category string `json:"category"`
		Score    int    `json:"score"`
	} `json:"endpoints"`
	Technologies []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"technologies"`
	Vulnerabilities []struct {
		CVE      string `json:"cve"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
	} `json:"vulnerabilities"`
}

// ReconRuns lists stored recon summaries, newest first, optionally filtered by target.
func (d *DB) ReconRuns(ctx context.Context, target string, limit int) ([]ReconRun, error) {
	db, err := d.conn()
	if err != nil {
		return nil, err
	}
	var w where
	if target != "" {
		w.add(`target LIKE ? ESCAPE '\'`, likeContains(target))
	}
	rows, err := db.QueryContext(ctx, `SELECT id, target, created_at, summary_json
		FROM recon_runs WHERE `+w.sql()+` ORDER BY created_at DESC LIMIT ?`,
		append(w.args, clampLimit(limit))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ReconRun{}
	for rows.Next() {
		var r ReconRun
		var raw string
		if err := rows.Scan(&r.ID, &r.Target, &r.CreatedAt, &raw); err != nil {
			return nil, err
		}
		var blob reconSummaryBlob
		if json.Unmarshal([]byte(raw), &blob) == nil {
			r.HostCount = len(blob.Hosts)
			r.EndpointCount = len(blob.Endpoints)
			for i, h := range blob.Hosts {
				if i >= 20 {
					break
				}
				r.SampleHosts = append(r.SampleHosts, h.Hostname)
			}
			for _, ep := range blob.Endpoints {
				if ep.Score > 0 || ep.Category != "" {
					r.InterestingEndpoints = append(r.InterestingEndpoints, ep.URL)
					if len(r.InterestingEndpoints) >= 25 {
						break
					}
				}
			}
			for _, t := range blob.Technologies {
				label := t.Name
				if t.Version != "" {
					label += " " + t.Version
				}
				r.Technologies = append(r.Technologies, label)
			}
			for _, v := range blob.Vulnerabilities {
				label := strings.TrimSpace(v.CVE + " " + v.Title)
				if v.Severity != "" {
					label = "[" + v.Severity + "] " + label
				}
				r.Vulnerabilities = append(r.Vulnerabilities, label)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
