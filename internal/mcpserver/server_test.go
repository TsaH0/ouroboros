package mcpserver

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

// --- fixture ---

const (
	idUserA   = "01HFLOWUSERA0000000000000A"
	idUserB   = "01HFLOWUSERB0000000000000B"
	idSQLi    = "01HFLOWSQLI00000000000000C"
	idLogin   = "01HFLOWLOGIN0000000000000D"
	idGit     = "01HFLOWGIT000000000000000E"
	idBinary  = "01HFLOWBIN000000000000000F"
	secretA   = "eyJhbGciOiJIUzI1NiJ9.userA.sig"
	secretB   = "eyJhbGciOiJIUzI1NiJ9.userB.sig"
	cookieA   = "session=aaaa1111"
	pngHeader = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
)

func newFixtureDB(t *testing.T) (*DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ouroboros.db")
	st, err := store.NewSQLiteStore(path)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	ctx := context.Background()
	base := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	flow := func(i int, id, method, url string, reqH map[string][]string, reqBody string, status int, respBody string, sc model.ScopeStatus) *model.Flow {
		host := strings.SplitN(strings.TrimPrefix(url, "https://"), "/", 2)[0]
		return &model.Flow{
			ID: id, Host: host, Scheme: "https", Port: 443, StartTime: base.Add(time.Duration(i) * time.Minute),
			Duration: 42 * time.Millisecond, State: model.FlowCompleted, ScopeStatus: sc,
			Request:  &model.Message{Method: method, URL: url, HTTPVersion: "HTTP/1.1", Headers: reqH, Body: []byte(reqBody)},
			Response: &model.Message{StatusCode: status, HTTPVersion: "HTTP/1.1", Headers: map[string][]string{"Content-Type": {"application/json"}, "Server": {"nginx/1.24.0"}}, Body: []byte(respBody)},
		}
	}
	flows := []*model.Flow{
		flow(1, idUserA, "GET", "https://api.example.com/api/users?id=42&redirect=https://evil.test",
			map[string][]string{"Host": {"api.example.com"}, "Authorization": {"Bearer " + secretA}, "Cookie": {cookieA}, "Accept": {"application/json"}},
			"", 200, `{"id":42,"email":"a@example.com"}`, model.ScopeInScope),
		flow(2, idUserB, "GET", "https://api.example.com/api/users?id=43",
			map[string][]string{"Host": {"api.example.com"}, "Authorization": {"Bearer " + secretB}, "Accept": {"application/json"}},
			"", 200, `{"id":43,"email":"b@example.com"}`, model.ScopeInScope),
		flow(3, idSQLi, "GET", "https://api.example.com/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
			map[string][]string{"Host": {"api.example.com"}},
			"", 500, "You have an error in your SQL syntax near 'UNION'", model.ScopeInScope),
		flow(4, idLogin, "POST", "https://api.example.com/login",
			map[string][]string{"Host": {"api.example.com"}, "Content-Type": {"application/x-www-form-urlencoded"}},
			"username=alice&password=it's%20a%20secret&role=admin", 401, `{"error":"bad creds"}`, model.ScopeInScope),
		flow(5, idGit, "GET", "https://cdn.other.test/.git/config",
			map[string][]string{"Host": {"cdn.other.test"}}, "", 403, "Forbidden", model.ScopeOutOfScope),
		flow(6, idBinary, "GET", "https://api.example.com/logo.png",
			map[string][]string{"Host": {"api.example.com"}}, "", 200, pngHeader+strings.Repeat("\xff", 64), model.ScopeInScope),
	}
	for _, f := range flows {
		if err := st.SaveFlow(ctx, f); err != nil {
			t.Fatalf("SaveFlow: %v", err)
		}
	}
	for _, a := range []*model.Analysis{
		{ID: "an-1", FlowID: idSQLi, Kind: "flow", Provider: "test", Model: "m", Summary: "Likely SQL injection in q, high severity", RawJSON: `{"x":1}`, CreatedAt: base},
		{ID: "an-2", FlowID: idUserA, Kind: "flow", Provider: "test", Model: "m", Summary: "Nothing notable", CreatedAt: base.Add(time.Second)},
	} {
		if err := st.SaveAnalysis(ctx, a); err != nil {
			t.Fatalf("SaveAnalysis: %v", err)
		}
	}
	if err := st.SaveScopePreset(ctx, &scope.Preset{ID: "p1", Name: "Example program", CreatedAt: base, UpdatedAt: base}); err != nil {
		t.Fatalf("SaveScopePreset: %v", err)
	}
	if err := st.SaveScopeRule(ctx, &scope.Rule{ID: "r1", PresetID: "p1", Kind: scope.RuleKindHost, Pattern: "*.example.com",
		MatchMode: scope.MatchModeWildcard, Action: scope.ActionInclude, Enabled: true, Priority: 10, CreatedAt: base, UpdatedAt: base}); err != nil {
		t.Fatalf("SaveScopeRule: %v", err)
	}
	for _, f := range []*model.Finding{
		{ID: "fd-1", CheckID: "cors-misconfig", Title: "CORS reflects arbitrary origin", Severity: model.SeverityHigh, Confidence: model.ConfidenceFirm,
			Host: "api.example.com", URL: "https://api.example.com/api/users", FlowIDs: []string{idUserA}, Evidence: "Access-Control-Allow-Origin: https://evil.test", Source: "passive", Status: model.FindingOpen, CreatedAt: base},
		{ID: "fd-2", CheckID: "missing-security-headers", Title: "Missing security headers", Severity: model.SeverityLow, Confidence: model.ConfidenceCertain,
			Host: "api.example.com", URL: "https://api.example.com/login", FlowIDs: []string{idLogin}, Source: "passive", Status: model.FindingOpen, CreatedAt: base},
		{ID: "fd-3", CheckID: "version-disclosure", Title: "Server version disclosed", Severity: model.SeverityInfo, Confidence: model.ConfidenceCertain,
			Host: "cdn.other.test", URL: "https://cdn.other.test/.git/config", FlowIDs: []string{idGit}, Source: "passive", Status: model.FindingOpen, CreatedAt: base},
	} {
		if _, err := st.SaveFinding(ctx, f); err != nil {
			t.Fatalf("SaveFinding: %v", err)
		}
	}
	if err := st.UpdateFinding(ctx, "fd-3", model.FindingFalsePositive, "CDN banner"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	db := NewDB(path)
	t.Cleanup(func() { db.Close() })
	return db, path
}

func connect(t *testing.T, db *DB) *mcp.ClientSession {
	t.Helper()
	return connectWith(t, db, Options{})
}

func connectWith(t *testing.T, db *DB, opts Options) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	srv := New(db, nil, opts)
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "v0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

// call invokes a tool and decodes its structured output into out. It fails
// the test on a tool error unless wantErr is set, and returns the error text.
func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, out any) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error: %v", name, err)
	}
	if res.IsError {
		return textOf(res)
	}
	if out != nil {
		b, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s: decode %s: %v", name, b, err)
		}
	}
	return ""
}

func mustCall(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, out any) {
	t.Helper()
	if msg := call(t, cs, name, args, out); msg != "" {
		t.Fatalf("%s: tool error: %s", name, msg)
	}
}

func textOf(res *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

// --- protocol surface ---

func TestToolsAreRegisteredReadOnlyWithFlatSchemas(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	want := map[string]bool{
		"overview": true, "list_hosts": true, "list_scope": true, "search_flows": true, "list_endpoints": true,
		"list_parameters": true, "triage_summary": true, "triage": true, "get_flow": true, "get_flow_body": true,
		"export_curl": true, "compare_flows": true, "list_analyses": true,
		"list_recon": true, "list_findings": true,
	}
	var schema map[string]any
	for tool, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if !want[tool.Name] {
			t.Errorf("unexpected tool %q", tool.Name)
			continue
		}
		delete(want, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("tool %q must be annotated read-only", tool.Name)
		}
		if tool.Name == "search_flows" {
			b, _ := json.Marshal(tool.InputSchema)
			_ = json.Unmarshal(b, &schema)
		}
	}
	for name := range want {
		t.Errorf("missing tool %q", name)
	}
	props, _ := schema["properties"].(map[string]any)
	for _, p := range []string{"host", "search", "status_class", "limit", "offset"} {
		if _, ok := props[p]; !ok {
			t.Errorf("search_flows schema missing top-level property %q (embedded filters must flatten): %v", p, props)
		}
	}
	if req, _ := schema["required"].([]any); len(req) != 0 {
		t.Errorf("search_flows should have no required args, got %v", req)
	}
}

func TestResourcesAndPrompts(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	ctx := context.Background()

	uris := map[string]bool{}
	for r, err := range cs.Resources(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		uris[r.URI] = true
	}
	for _, u := range []string{"ouroboros://methodology/validation-gate", "ouroboros://methodology/fingerprinting", "ouroboros://recon/reporting", "ouroboros://recon/vuln-scanning"} {
		if !uris[u] {
			t.Errorf("missing resource %s (have %v)", u, uris)
		}
	}
	rr, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "ouroboros://methodology/validation-gate"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rr.Contents) != 1 || !strings.Contains(rr.Contents[0].Text, "7-question") {
		t.Errorf("validation-gate content unexpected: %+v", rr.Contents)
	}

	gp, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "validate_finding", Arguments: map[string]string{
		"flow_id": idUserB, "vuln_class": "IDOR", "baseline_flow_id": idUserA,
	}})
	if err != nil {
		t.Fatal(err)
	}
	text := gp.Messages[0].Content.(*mcp.TextContent).Text
	for _, s := range []string{idUserB, "compare_flows", "validation-gate"} {
		if !strings.Contains(text, s) {
			t.Errorf("validate_finding prompt missing %q:\n%s", s, text)
		}
	}
	if _, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "hunt", Arguments: map[string]string{"target": "api.example.com"}}); err != nil {
		t.Errorf("hunt prompt: %v", err)
	}
}

// --- layer 1/2 ---

func TestOverviewAndHosts(t *testing.T) {
	db, path := newFixtureDB(t)
	cs := connect(t, db)
	var o Overview
	mustCall(t, cs, "overview", nil, &o)
	if o.TotalFlows != 6 || o.UniqueHosts != 2 || o.Analyses != 2 || o.DatabasePath != path {
		t.Errorf("overview = %+v", o)
	}
	if o.ScopeCounts["in_scope"] != 5 || o.ScopeCounts["out_of_scope"] != 1 {
		t.Errorf("scope counts = %v", o.ScopeCounts)
	}
	if o.StatusClasses["2xx"] != 3 || o.StatusClasses["4xx"] != 2 || o.StatusClasses["5xx"] != 1 {
		t.Errorf("status classes = %v", o.StatusClasses)
	}
	if len(o.ScopePresets) != 1 || o.ScopePresets[0].RuleCount != 1 {
		t.Errorf("presets = %+v", o.ScopePresets)
	}

	var h listHostsOut
	mustCall(t, cs, "list_hosts", nil, &h)
	if len(h.Hosts) != 2 || h.Hosts[0].Host != "api.example.com" || h.Hosts[0].Flows != 5 || h.Hosts[0].ServerErrors != 1 || h.Hosts[0].AuthErrors != 1 {
		t.Errorf("hosts = %+v", h.Hosts)
	}
}

func TestSearchFlowsFiltersAndPaging(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	cases := []struct {
		name  string
		args  map[string]any
		total int
	}{
		{"all", nil, 6},
		{"host", map[string]any{"host": "cdn."}, 1},
		{"method case-insensitive", map[string]any{"method": "post"}, 1},
		{"status", map[string]any{"status": 500}, 1},
		{"status class", map[string]any{"status_class": "4xx"}, 2},
		{"scope", map[string]any{"scope": "out_of_scope"}, 1},
		{"search response body", map[string]any{"search": "b@example.com"}, 1},
		{"search request body", map[string]any{"search": "alice"}, 1},
		{"combined", map[string]any{"host": "api", "status_class": "2xx", "path": "/api/users"}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out searchFlowsOut
			mustCall(t, cs, "search_flows", tc.args, &out)
			if out.Total != tc.total || out.Returned != tc.total {
				t.Errorf("total=%d returned=%d, want %d", out.Total, out.Returned, tc.total)
			}
		})
	}

	var page searchFlowsOut
	mustCall(t, cs, "search_flows", map[string]any{"limit": 2, "offset": 1}, &page)
	if page.Total != 6 || len(page.Flows) != 2 || page.Flows[0].ID != idGit || page.Flows[1].ID != idLogin {
		t.Errorf("paging: total=%d flows=%+v (want newest-first, skipping %s)", page.Total, page.Flows, idBinary)
	}

	if msg := call(t, cs, "search_flows", map[string]any{"status_class": "9xx"}, nil); !strings.Contains(msg, "status_class") {
		t.Errorf("invalid status_class should be a tool error, got %q", msg)
	}
}

// Regression: query.sh interpolated arguments straight into SQL.
func TestSearchFlowsIsInjectionSafe(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	for _, payload := range []string{
		"x' OR '1'='1",
		"x%' OR 1=1 --",
		"'; DROP TABLE flows; --",
		"%",
		"_",
	} {
		var out searchFlowsOut
		mustCall(t, cs, "search_flows", map[string]any{"host": payload, "search": payload}, &out)
		if out.Total != 0 {
			t.Errorf("payload %q matched %d flows; arguments must be bound literals", payload, out.Total)
		}
	}
	var o Overview
	mustCall(t, cs, "overview", nil, &o)
	if o.TotalFlows != 6 {
		t.Fatalf("flows table damaged: %d flows", o.TotalFlows)
	}
}

func TestDatabaseIsQueryOnly(t *testing.T) {
	db, _ := newFixtureDB(t)
	conn, err := db.conn()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`DELETE FROM flows`); err == nil {
		t.Fatal("write succeeded; the MCP connection must be query_only")
	}
}

func TestMissingDatabaseIsToolErrorNotCrash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.db")
	cs := connect(t, NewDB(path))
	msg := call(t, cs, "overview", nil, nil)
	if !strings.Contains(msg, "not found") || !strings.Contains(msg, path) {
		t.Errorf("want helpful not-found error, got %q", msg)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("server must not create a database file")
	}
}

func TestEndpointsAndParameters(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)

	var e endpointsOut
	mustCall(t, cs, "list_endpoints", map[string]any{"host": "api.example.com"}, &e)
	if len(e.Endpoints) != 4 {
		t.Fatalf("endpoints = %+v", e.Endpoints)
	}
	if top := e.Endpoints[0]; top.Path != "https://api.example.com/api/users" || top.Requests != 2 || len(top.StatusCodes) != 1 || top.StatusCodes[0] != 200 {
		t.Errorf("top endpoint = %+v", top)
	}

	var p paramsOut
	mustCall(t, cs, "list_parameters", map[string]any{"risky_only": true}, &p)
	got := map[string]string{}
	for _, g := range p.Endpoints {
		for _, prm := range g.Params {
			got[prm.Location+":"+prm.Name] = prm.Risk
		}
	}
	want := map[string]string{
		"query:id":       "IDOR_CANDIDATE",
		"query:redirect": "OPEN_REDIRECT_OR_SSRF",
		"form:password":  "CREDENTIAL_OR_SECRET",
		"form:role":      "PRIVILEGE_ESCALATION",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("param %s risk = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	if _, ok := got["query:q"]; ok {
		t.Error("risky_only must drop unclassified params")
	}
}

// --- layer 3 ---

func TestTriageCategories(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	cases := []struct {
		category string
		wantIDs  []string
		label    string
	}{
		{CatInjection, []string{idSQLi}, "SQL_INJECTION"},
		{CatRiskyParams, []string{idLogin, idUserB, idUserA}, "IDOR_CANDIDATE"},
		{CatServerErrors, []string{idSQLi}, "HTTP_500"},
		{CatAuth, []string{idGit, idLogin, idUserB, idUserA}, "AUTHENTICATED_REQUEST"},
		{CatSensitivePaths, []string{idGit}, "SOURCE_CONTROL"},
	}
	for _, tc := range cases {
		t.Run(tc.category, func(t *testing.T) {
			var r TriageResult
			mustCall(t, cs, "triage", map[string]any{"category": tc.category}, &r)
			var ids []string
			labels := map[string]bool{}
			for _, f := range r.Findings {
				ids = append(ids, f.FlowID)
				for _, l := range f.Labels {
					labels[l] = true
				}
			}
			if strings.Join(ids, ",") != strings.Join(tc.wantIDs, ",") {
				t.Errorf("ids = %v, want %v", ids, tc.wantIDs)
			}
			if !labels[tc.label] {
				t.Errorf("labels %v missing %s", labels, tc.label)
			}
			if r.Scanned != 6 || r.TotalMatches != len(tc.wantIDs) {
				t.Errorf("scanned=%d total=%d", r.Scanned, r.TotalMatches)
			}
		})
	}

	var r TriageResult
	mustCall(t, cs, "triage", map[string]any{"category": CatServerErrors}, &r)
	if !strings.Contains(r.Findings[0].Snippet, "SQL syntax") {
		t.Errorf("server error snippet = %q", r.Findings[0].Snippet)
	}

	// Password in a POST form body is not a secret-in-URL leak.
	mustCall(t, cs, "triage", map[string]any{"category": CatRiskyParams, "method": "POST"}, &r)
	for _, ev := range r.Findings[0].Evidence {
		if ev == "form:password" {
			t.Errorf("form password must not be flagged as SECRET_IN_URL: %v", r.Findings[0].Evidence)
		}
	}

	if msg := call(t, cs, "triage", map[string]any{"category": "bogus"}, nil); !strings.Contains(msg, "category must be") {
		t.Errorf("bad category error = %q", msg)
	}
}

func TestTriageSummaryMatchesCategories(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	var s TriageSummary
	mustCall(t, cs, "triage_summary", map[string]any{"scope": "in_scope"}, &s)
	got := map[string]int{}
	for _, c := range s.Categories {
		got[c.Category] = c.Matches
	}
	want := map[string]int{CatInjection: 1, CatRiskyParams: 3, CatServerErrors: 1, CatAuth: 3, CatSensitivePaths: 0}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %d, want %d (scope filter must apply)", k, got[k], v)
		}
	}
	if s.Scanned != 5 {
		t.Errorf("scanned = %d, want 5", s.Scanned)
	}
}

// --- layer 4 ---

func TestGetFlowRedactsCredentialsByDefault(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "get_flow", Arguments: map[string]any{"id": "01HFLOWUSERA"}})
	if err != nil || res.IsError {
		t.Fatalf("get_flow by prefix: %v %s", err, textOf(res))
	}
	raw, _ := json.Marshal(res)
	for _, secret := range []string{secretA, cookieA} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("credential %q leaked into tool result", secret)
		}
	}
	var f FlowDetail
	b, _ := json.Marshal(res.StructuredContent)
	_ = json.Unmarshal(b, &f)
	if f.ID != idUserA || !f.Redacted {
		t.Errorf("flow = %+v", f)
	}
	if got := f.Request.Headers["Authorization"][0]; !strings.HasPrefix(got, "Bearer <redacted") {
		t.Errorf("Authorization = %q, want scheme kept and token redacted", got)
	}
	if f.Request.Headers["Accept"][0] != "application/json" {
		t.Error("non-sensitive headers must be untouched")
	}
	if f.Response == nil || f.Response.Body == nil || f.Response.Body.Content != `{"id":42,"email":"a@example.com"}` {
		t.Errorf("response body = %+v", f.Response)
	}

	var plain FlowDetail
	mustCall(t, connectWith(t, db, Options{AllowCredentials: true}), "get_flow", map[string]any{"id": idUserA, "include_credentials": true, "include_bodies": false}, &plain)
	if plain.Request.Headers["Authorization"][0] != "Bearer "+secretA || plain.Redacted || plain.Request.Body != nil || plain.Response.Body != nil {
		t.Errorf("opt-in credentials / body omission failed: %+v", plain)
	}
}

// Redaction protects the user from the model, so the model alone must not be
// able to switch it off.
func TestCredentialsNeedOperatorConsent(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	for tool, args := range map[string]map[string]any{
		"get_flow":      {"id": idUserA, "include_credentials": true},
		"export_curl":   {"id": idUserA, "include_credentials": true},
		"compare_flows": {"id_a": idUserA, "id_b": idUserB, "include_credentials": true},
	} {
		msg := call(t, cs, tool, args, nil)
		if !strings.Contains(msg, "--allow-credentials") || strings.Contains(msg, secretA) {
			t.Errorf("%s: got %q, want a refusal naming the operator flag", tool, msg)
		}
	}
}

func TestFlowIDResolution(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	if msg := call(t, cs, "get_flow", map[string]any{"id": "01HFLOW"}, nil); !strings.Contains(msg, "ambiguous") {
		t.Errorf("ambiguous prefix error = %q", msg)
	}
	if msg := call(t, cs, "get_flow", map[string]any{"id": "nope"}, nil); !strings.Contains(msg, "not found") {
		t.Errorf("unknown id error = %q", msg)
	}
	// LIKE wildcards in a prefix are literals, not "match anything".
	if msg := call(t, cs, "get_flow", map[string]any{"id": "%"}, nil); !strings.Contains(msg, "not found") {
		t.Errorf("wildcard prefix error = %q", msg)
	}
}

func TestGetFlowBodyPagingAndBinary(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)

	var b bodyOut
	mustCall(t, cs, "get_flow_body", map[string]any{"id": idUserA, "max_bytes": 10}, &b)
	if b.Content != `{"id":42,"` || !b.Truncated || b.Size != 33 || b.Part != "response" {
		t.Errorf("page 1 = %+v", b)
	}
	b = bodyOut{}
	mustCall(t, cs, "get_flow_body", map[string]any{"id": idUserA, "offset": 10, "max_bytes": 100}, &b)
	if b.Content != `email":"a@example.com"}` || b.Truncated || b.Offset != 10 || b.Returned != 23 {
		t.Errorf("page 2 = %+v", b)
	}
	mustCall(t, cs, "get_flow_body", map[string]any{"id": idLogin, "part": "request"}, &b)
	if !strings.HasPrefix(b.Content, "username=alice") {
		t.Errorf("request body = %+v", b)
	}
	mustCall(t, cs, "get_flow_body", map[string]any{"id": idBinary}, &b)
	if b.Encoding != "base64" || b.Size != len(pngHeader)+64 {
		t.Errorf("binary body = %+v", b)
	}
}

func TestViewBodyDoesNotSplitRunes(t *testing.T) {
	v := viewBody([]byte("héllo"), 0, 2) // 'é' is 2 bytes at offset 1
	if v.Encoding != "utf-8" || v.Content != "h" || !v.Truncated {
		t.Errorf("view = %+v", v)
	}
}

func TestExportCurl(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)

	var c CurlExport
	mustCall(t, cs, "export_curl", map[string]any{"id": idUserA}, &c)
	if strings.Contains(c.Command, secretA) || strings.Contains(c.Command, cookieA) {
		t.Fatalf("credentials leaked into curl: %s", c.Command)
	}
	for _, want := range []string{
		`"Authorization: ${OUROBOROS_AUTHORIZATION}"`,
		`"Cookie: ${OUROBOROS_COOKIE}"`,
		`'Accept: application/json'`,
		`'https://api.example.com/api/users?id=42&redirect=https://evil.test'`,
	} {
		if !strings.Contains(c.Command, want) {
			t.Errorf("curl missing %s:\n%s", want, c.Command)
		}
	}
	if strings.Contains(c.Command, "Host:") {
		t.Error("Host header should be left to curl")
	}
	if len(c.EnvVars) != 2 {
		t.Errorf("env vars = %v", c.EnvVars)
	}

	// Single quotes in the body must be shell-escaped.
	mustCall(t, cs, "export_curl", map[string]any{"id": idLogin}, &c)
	if !strings.Contains(c.Command, `--data-raw 'username=alice&password=it'\''s%20a%20secret&role=admin'`) {
		t.Errorf("body not shell-quoted:\n%s", c.Command)
	}

	mustCall(t, connectWith(t, db, Options{AllowCredentials: true}), "export_curl", map[string]any{"id": idUserA, "include_credentials": true}, &c)
	if !strings.Contains(c.Command, "'Authorization: Bearer "+secretA+"'") || c.Redacted {
		t.Errorf("opt-in credentials missing:\n%s", c.Command)
	}
}

func TestCompareFlowsForIDOR(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	var c FlowComparison
	mustCall(t, cs, "compare_flows", map[string]any{"id_a": idUserA, "id_b": idUserB}, &c)
	if !c.SameEndpoint || c.StatusA != 200 || c.StatusB != 200 {
		t.Errorf("comparison = %+v", c)
	}
	if got := strings.Join(c.RequestHeaders.OnlyInA, ","); got != "cookie" {
		t.Errorf("only_in_a = %q", got)
	}
	auth, ok := c.RequestHeaders.Changed["authorization"]
	if !ok || strings.Contains(auth[0], secretA) || strings.Contains(auth[1], secretB) {
		t.Errorf("authorization change must be present and redacted: %v", c.RequestHeaders.Changed)
	}
	if c.ResponseBody.Equal || c.ResponseBody.FirstDiffOffset != 7 || !strings.Contains(c.ResponseBody.ContextB, "43") {
		t.Errorf("response body diff = %+v", c.ResponseBody)
	}
	if !c.RequestBody.Equal || c.RequestBody.FirstDiffOffset != -1 {
		t.Errorf("request body diff = %+v", c.RequestBody)
	}
}

// --- layer 5 ---

func TestAnalysesAndScope(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)

	var a analysesOut
	mustCall(t, cs, "list_analyses", nil, &a)
	if len(a.Analyses) != 2 || a.Analyses[0].RawJSON != "" {
		t.Errorf("analyses = %+v", a.Analyses)
	}
	mustCall(t, cs, "list_analyses", map[string]any{"flagged_only": true, "include_raw": true}, &a)
	if len(a.Analyses) != 1 || a.Analyses[0].FlowID != idSQLi || !a.Analyses[0].Flagged || a.Analyses[0].RawJSON == "" || a.Analyses[0].Host != "api.example.com" {
		t.Errorf("flagged analyses = %+v", a.Analyses)
	}
	mustCall(t, cs, "list_analyses", map[string]any{"flow_id": "01HFLOWUSERA"}, &a)
	if len(a.Analyses) != 1 || a.Analyses[0].ID != "an-2" {
		t.Errorf("per-flow analyses = %+v", a.Analyses)
	}

	var s scopeOut
	mustCall(t, cs, "list_scope", nil, &s)
	if len(s.Rules) != 1 || s.Rules[0].Preset != "Example program" || s.Rules[0].Pattern != "*.example.com" || !s.Rules[0].Enabled {
		t.Errorf("scope = %+v", s)
	}
}

// --- pure helpers ---

func TestEnvVarNameIsShellSafe(t *testing.T) {
	if got := envVarName("X-Api-Key", 0); got != "OUROBOROS_X_API_KEY" {
		t.Errorf("got %s", got)
	}
	if got := envVarName("Cookie", 1); got != "OUROBOROS_COOKIE_2" {
		t.Errorf("got %s", got)
	}
}

func TestClassifyDecodesURL(t *testing.T) {
	s := scannedFlow{FlowSummary: FlowSummary{ID: "x", URL: "/p?q=%3Cscript%3Ealert(1)%3C/script%3E&file=../../etc/passwd"}}
	f := classify(s)[CatInjection]
	if f == nil || !containsStr(f.Labels, "XSS") || !containsStr(f.Labels, "PATH_TRAVERSAL") {
		t.Errorf("injection finding = %+v", f)
	}
	if r := classify(s)[CatRiskyParams]; r == nil || !containsStr(r.Labels, "FILE_INCLUSION") {
		t.Errorf("risky params = %+v", r)
	}
	clean := scannedFlow{FlowSummary: FlowSummary{ID: "y", URL: "/products/selection?page_size=10", Status: 200}}
	if got := classify(clean); len(got) != 0 {
		t.Errorf("benign flow flagged: %+v", got)
	}
}

func TestNestedJSONParamsAndSecurityHeadersTriage(t *testing.T) {
	body := []byte(`{"user":{"role":"admin","account_id":42}}`)
	params := extractParams("https://api.example.com/v1/profile", map[string][]string{"Content-Type": {"application/json"}}, body)
	foundRole, foundAcct := false, false
	for _, p := range params {
		if p.Name == "user.role" && p.Risk == "PRIVILEGE_ESCALATION" {
			foundRole = true
		}
		if p.Name == "user.account_id" && p.Risk == "IDOR_CANDIDATE" {
			foundAcct = true
		}
	}
	if !foundRole || !foundAcct {
		t.Fatalf("nested JSON params not classified: %+v", params)
	}

	sf := scannedFlow{
		FlowSummary: FlowSummary{ID: "hdr-1", Method: "GET", Host: "api.example.com", URL: "https://api.example.com/me", Status: 200},
		reqHeaders:  map[string][]string{"Origin": {"https://evil.test"}},
		respHeaders: map[string][]string{
			"Access-Control-Allow-Origin":      {"https://evil.test"},
			"Access-Control-Allow-Credentials": {"true"},
			"Set-Cookie":                       {"sid=abc; Path=/"},
			"X-Powered-By":                     {"Express"},
		},
	}
	res := classify(sf)
	f, ok := res[CatSecurityHeaders]
	if !ok {
		t.Fatal("expected security_headers finding")
	}
	for _, want := range []string{"CORS_REFLECTED_ORIGIN", "COOKIE_NO_HTTPONLY", "COOKIE_NO_SECURE", "TECH_BANNER"} {
		if !containsStr(f.Labels, want) {
			t.Errorf("missing label %s in %v", want, f.Labels)
		}
	}
}

func TestListFindings(t *testing.T) {
	db, _ := newFixtureDB(t)
	cs := connect(t, db)
	var out findingsOut
	call(t, cs, "list_findings", nil, &out)
	if len(out.Findings) != 2 || out.Findings[0].ID != "fd-1" || out.Findings[0].FlowIDs[0] != idUserA {
		t.Fatalf("default listing (most severe first, false positives hidden): %+v", out.Findings)
	}
	call(t, cs, "list_findings", map[string]any{"min_severity": "medium"}, &out)
	if len(out.Findings) != 1 || out.Findings[0].Severity != "high" {
		t.Fatalf("min_severity: %+v", out.Findings)
	}
	call(t, cs, "list_findings", map[string]any{"include_false_positives": true}, &out)
	if len(out.Findings) != 3 {
		t.Fatalf("include_false_positives: %d", len(out.Findings))
	}
	call(t, cs, "list_findings", map[string]any{"host": "cdn", "status": "false_positive"}, &out)
	if len(out.Findings) != 1 || out.Findings[0].Notes != "CDN banner" {
		t.Fatalf("host+status: %+v", out.Findings)
	}
}

// Most captured bodies are compressed; they came back as base64 noise.
func TestCompressedBodiesAreReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "z.db")
	st, err := store.NewSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write([]byte(`{"hidden":"` + strings.Repeat("needle ", 20) + `"}`))
	zw.Close()
	f := &model.Flow{ID: "01ZIP", Host: "a.test", Scheme: "https", StartTime: time.Now(), State: model.FlowCompleted,
		Request: &model.Message{Method: "GET", URL: "https://a.test/", Headers: map[string][]string{
			"X-Vault-Token": {"hvs.topsecret"}, "Authorization": {"rawsecret value"}}},
		Response: &model.Message{StatusCode: 200, Body: z.Bytes(), Headers: map[string][]string{
			"Content-Encoding": {"gzip"}, "Content-Type": {"application/json"}}}}
	if err := st.SaveFlow(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveFinding(context.Background(), &model.Finding{ID: "old", CheckID: "cookie-flags", Title: "Cookie", Host: "a.test",
		Severity: model.SeverityLow, Evidence: "Set-Cookie: sid=topsecret; Path=/", FlowIDs: []string{f.ID}, Status: model.FindingOpen, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	db := NewDB(path)
	defer db.Close()
	cs := connect(t, db)

	var body bodyOut
	mustCall(t, cs, "get_flow_body", map[string]any{"id": f.ID, "max_bytes": 20}, &body)
	if body.Encoding != "utf-8" || body.DecodedFrom != "gzip" || !strings.HasPrefix(body.Content, `{"hidden":"needle`) || !body.Truncated {
		t.Errorf("body = %+v", body)
	}
	var found searchFlowsOut
	mustCall(t, cs, "search_flows", map[string]any{"search": "needle"}, &found)
	if found.Total != 1 {
		t.Errorf("search found %d flows", found.Total)
	}
	for _, tool := range []string{"get_flow", "export_curl", "list_findings"} {
		args := map[string]any{"id": f.ID}
		if tool == "list_findings" {
			args = nil
		}
		var out any
		if text := call(t, cs, tool, args, &out); strings.Contains(text+fmt.Sprint(out), "topsecret") || strings.Contains(text+fmt.Sprint(out), "rawsecret") {
			t.Errorf("%s shows a secret: %s", tool, text)
		}
	}
}
