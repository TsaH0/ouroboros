package store

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/query"
)

// fixtureFlows is a small, varied history shared by the parity tests.
func fixtureFlows() []*model.Flow {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mk := func(i int, method, url string, status int, respCT string, reqBody, respBody string, src model.Source, sc model.ScopeStatus) *model.Flow {
		f := &model.Flow{
			ID:          fmt.Sprintf("01J%023d", i),
			StartTime:   base.Add(time.Duration(i) * time.Second),
			Scheme:      "https",
			Host:        hostOf(url),
			State:       model.FlowCompleted,
			ScopeStatus: sc,
			Source:      src,
			Protocol:    model.ProtoHTTP1,
			Request: &model.Message{Method: method, URL: url, HTTPVersion: "HTTP/1.1",
				Headers: map[string][]string{"User-Agent": {"ua-test"}}, Body: []byte(reqBody)},
		}
		if status > 0 {
			f.Response = &model.Message{StatusCode: status, HTTPVersion: "HTTP/1.1",
				Headers: map[string][]string{"Content-Type": {respCT}}, Body: []byte(respBody)}
		}
		return f
	}
	return []*model.Flow{
		mk(1, "GET", "https://api.example.com/v1/users?id=1", 200, "application/json", "", `{"token":"abc123secret"}`, model.SourceProxy, model.ScopeInScope),
		mk(2, "POST", "https://api.example.com/v1/login", 401, "application/json", `user=admin&pass=x`, `{"error":"bad"}`, model.SourceProxy, model.ScopeInScope),
		mk(3, "GET", "https://cdn.example.net/app.js", 200, "application/javascript", "", "console.log(1)", model.SourceProxy, model.ScopeOutOfScope),
		mk(4, "GET", "https://api.example.com/v1/users?id=2", 500, "text/html", "", "Traceback (most recent call last)", model.SourceRepeater, model.ScopeInScope),
		mk(5, "DELETE", "https://api.example.com/v1/users/9", 0, "", "", "", model.SourceProxy, model.ScopeUnknown),
		mk(6, "GET", "https://shop.example.org/style.css?v=2", 304, "text/css", "", "", model.SourceProxy, model.ScopeOutOfScope),
	}
}

func hostOf(u string) string {
	s := u[len("https://"):]
	for i := range s {
		if s[i] == '/' {
			return s[:i]
		}
	}
	return s
}

func newTempSQLite(t *testing.T) *SQLiteStore {
	t.Helper()
	s, err := NewSQLiteStore(filepath.Join(t.TempDir(), "o.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func ids(page *FlowPage) []string {
	var out []string
	for _, f := range page.Flows {
		out = append(out, f.ID[len(f.ID)-1:])
	}
	return out
}

// The SQL compiler and the in-memory matcher must agree on every query, or
// paged loads and live updates would show different rows.
func TestQueryParitySQLiteVsMemory(t *testing.T) {
	ctx := context.Background()
	sq := newTempSQLite(t)
	mem := NewMemoryStore()
	for _, f := range fixtureFlows() {
		if err := sq.SaveFlow(ctx, f); err != nil {
			t.Fatal(err)
		}
		_ = mem.SaveFlow(ctx, f)
	}
	cases := map[string]string{
		"":                          "654321",
		"host:api.example.com":      "5421",
		"-host:api.example.com":     "63",
		"host:*.example.com":        "5421",
		"status:4xx":                "2",
		"status:400-599":            "42",
		"status:>=300":              "642",
		"method:POST,DELETE":        "52",
		"in:scope":                  "421",
		"in:out":                    "63",
		"in:unknown":                "5",
		"source:repeater":           "4",
		"ext:js":                    "3",
		"ext:css":                   "6",
		"mime:json":                 "21",
		"body~abc123":               "1",
		"body~v1/users":             "",
		"any~v1/users":              "541",
		"resp~Traceback":            "4",
		"req~admin":                 "2",
		`body~"most recent"`:        "4",
		"users":                     "541",
		"has:response -status:200":  "642",
		"path:/v1/users":            "541",
		"header~ua-test status:200": "31",
		"secret":                    "1",
		"id:01J00000000000000000000000000000000000000000000004": "",
	}
	for q, want := range cases {
		pq, err := query.Parse(q)
		if err != nil {
			t.Fatalf("%q: %v", q, err)
		}
		for name, st := range map[string]Store{"sqlite": sq, "memory": mem} {
			page, err := st.QueryFlows(ctx, FlowQuery{Filter: pq})
			if err != nil {
				t.Fatalf("%s %q: %v", name, q, err)
			}
			got := ""
			for _, id := range ids(page) {
				got += id
			}
			if got != want {
				t.Errorf("%s %q = %q, want %q", name, q, got, want)
			}
		}
	}
}

func TestShortBodySearchIsAnExplicitError(t *testing.T) {
	sq := newTempSQLite(t)
	_, err := sq.QueryFlows(context.Background(), FlowQuery{Filter: query.MustParse("body~ab")})
	if err == nil {
		t.Fatal("expected an error for a 2-character body search")
	}
}

func TestKeysetPaginationVisitsEveryFlowOnce(t *testing.T) {
	ctx := context.Background()
	for name, st := range map[string]Store{"sqlite": newTempSQLite(t), "memory": NewMemoryStore()} {
		for _, f := range fixtureFlows() {
			if err := st.SaveFlow(ctx, f); err != nil {
				t.Fatal(err)
			}
		}
		for _, asc := range []bool{false, true} {
			var got string
			cursor := ""
			pages := 0
			for {
				page, err := st.QueryFlows(ctx, FlowQuery{Cursor: cursor, Limit: 4, Ascending: asc})
				if err != nil {
					t.Fatal(err)
				}
				pages++
				for _, id := range ids(page) {
					got += id
				}
				if page.Next == "" {
					break
				}
				cursor = page.Next
			}
			want := "654321"
			if asc {
				want = "123456"
			}
			if got != want || pages != 2 {
				t.Errorf("%s asc=%v: got %q in %d pages", name, asc, got, pages)
			}
		}
	}
}

func TestBodiesAreCompressedAndRawRoundTrips(t *testing.T) {
	ctx := context.Background()
	sq := newTempSQLite(t)
	big := bytes.Repeat([]byte(`{"item":"value"},`), 5000)
	raw := []byte("GET /x HTTP/1.1\r\nhost: a\r\nX-Weird:  spaced\r\n\r\n")
	f := &model.Flow{ID: "01JRAW", Host: "a", StartTime: time.Now(), State: model.FlowCompleted,
		Request:  &model.Message{Method: "GET", URL: "https://a/x", Raw: raw},
		Response: &model.Message{StatusCode: 200, Body: big},
		TLS:      &model.TLSInfo{Version: "TLS 1.3", ALPN: "h2"}, Protocol: model.ProtoHTTP2, ParentFlowID: "01JPARENT", Source: model.SourceRepeater}
	if err := sq.SaveFlow(ctx, f); err != nil {
		t.Fatal(err)
	}
	var codec string
	var stored int
	if err := sq.db.QueryRow(`SELECT codec, length(resp_body) FROM flow_bodies WHERE flow_id='01JRAW'`).Scan(&codec, &stored); err != nil {
		t.Fatal(err)
	}
	if codec != "zstd" || stored > len(big)/10 {
		t.Fatalf("codec %s stored %d of %d", codec, stored, len(big))
	}
	got, err := sq.GetFlow(ctx, "01JRAW")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Response.Body, big) || !bytes.Equal(got.Request.Raw, raw) {
		t.Fatal("bodies did not round trip")
	}
	if got.TLS == nil || got.TLS.ALPN != "h2" || got.Protocol != model.ProtoHTTP2 || got.ParentFlowID != "01JPARENT" || got.Source != model.SourceRepeater {
		t.Fatalf("metadata lost: %+v", got)
	}
}

// Saving a flow twice (intercepted, then completed) must keep exactly one FTS
// row and its bodies: INSERT OR REPLACE would cascade-delete the bodies.
func TestResaveKeepsBodiesAndSingleFTSRow(t *testing.T) {
	ctx := context.Background()
	sq := newTempSQLite(t)
	f := fixtureFlows()[0]
	for i := 0; i < 3; i++ {
		if err := sq.SaveFlow(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := sq.db.QueryRow(`SELECT count(*) FROM flows_fts WHERE flows_fts MATCH '"abc123"'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("fts rows = %d", n)
	}
	got, _ := sq.GetFlow(ctx, f.ID)
	if string(got.Response.Body) != `{"token":"abc123secret"}` {
		t.Fatalf("body lost: %q", got.Response.Body)
	}
	if err := sq.ClearFlows(ctx); err != nil {
		t.Fatal(err)
	}
	_ = sq.db.QueryRow(`SELECT count(*) FROM flows_fts WHERE flows_fts MATCH '"abc123"'`).Scan(&n)
	var b int
	_ = sq.db.QueryRow(`SELECT count(*) FROM flow_bodies`).Scan(&b)
	if n != 0 || b != 0 {
		t.Fatalf("after delete: fts %d bodies %d", n, b)
	}
}

func TestListRecentFlowsIsPartialAndBounded(t *testing.T) {
	ctx := context.Background()
	for name, st := range map[string]Store{"sqlite": newTempSQLite(t), "memory": NewMemoryStore()} {
		for _, f := range fixtureFlows() {
			_ = st.SaveFlow(ctx, f)
		}
		got, err := st.ListRecentFlows(ctx, 3)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 3 || got[0].ID[len(got[0].ID)-1:] != "4" || got[2].ID[len(got[2].ID)-1:] != "6" {
			t.Fatalf("%s: wrong window", name)
		}
		for _, f := range got {
			if !f.Partial || f.Summary == nil {
				t.Fatalf("%s: flow not partial", name)
			}
			if f.Response != nil && f.Response.Body != nil {
				t.Fatalf("%s: partial flow carries a body", name)
			}
		}
		if got[0].Summary.Status != 500 || got[0].Summary.MIME != "text/html" {
			t.Fatalf("%s: summary %+v", name, got[0].Summary)
		}
	}
}

func TestFindingsDedupAndFilter(t *testing.T) {
	ctx := context.Background()
	for name, st := range map[string]Store{"sqlite": newTempSQLite(t), "memory": NewMemoryStore()} {
		f1 := &model.Finding{ID: "F1", CheckID: "cors", Title: "CORS", Severity: model.SeverityHigh, Host: "a.com", URL: "https://a.com/x?y=1", FlowIDs: []string{"A"}, CreatedAt: time.Now()}
		f2 := &model.Finding{ID: "F2", CheckID: "cors", Title: "CORS", Severity: model.SeverityHigh, Host: "a.com", URL: "https://a.com/x?y=2", FlowIDs: []string{"B"}, CreatedAt: time.Now()}
		f3 := &model.Finding{ID: "F3", CheckID: "cookie", Title: "Cookie", Severity: model.SeverityLow, Host: "b.com", URL: "https://b.com/", FlowIDs: []string{"C"}, CreatedAt: time.Now()}
		for i, f := range []*model.Finding{f1, f2, f3} {
			created, err := st.SaveFinding(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			if created != (i != 1) {
				t.Fatalf("%s: finding %d created=%v", name, i, created)
			}
		}
		if f2.ID != "F1" {
			t.Fatalf("%s: duplicate should report the existing ID, got %s", name, f2.ID)
		}
		all, _ := st.ListFindings(ctx, FindingFilter{})
		if len(all) != 2 || all[0].CheckID != "cors" || len(all[0].FlowIDs) != 2 {
			t.Fatalf("%s: %+v", name, all)
		}
		high, _ := st.ListFindings(ctx, FindingFilter{MinSeverity: model.SeverityMedium})
		if len(high) != 1 {
			t.Fatalf("%s: min severity filter", name)
		}
		if err := st.UpdateFinding(ctx, "F3", model.FindingFalsePositive, "expected"); err != nil {
			t.Fatal(err)
		}
		fp, _ := st.ListFindings(ctx, FindingFilter{Status: model.FindingFalsePositive})
		if len(fp) != 1 || fp[0].Notes != "expected" {
			t.Fatalf("%s: status update", name)
		}
		if err := st.UpdateFinding(ctx, "nope", model.FindingOpen, ""); err == nil {
			t.Fatalf("%s: unknown finding should error", name)
		}
	}
}

func TestWSMessagesRoundTripAndClear(t *testing.T) {
	ctx := context.Background()
	for name, st := range map[string]Store{"sqlite": newTempSQLite(t), "memory": NewMemoryStore()} {
		for i := 0; i < 5; i++ {
			conn := "c1"
			if i%2 == 1 {
				conn = "c2"
			}
			_ = st.SaveWSMessage(ctx, &model.WSMessage{ID: fmt.Sprintf("W%d", i), ConnID: conn, Direction: model.WSClientToServer,
				Opcode: 1, Payload: bytes.Repeat([]byte{'a' + byte(i)}, 100), Time: time.Now()})
		}
		c1, _ := st.ListWSMessages(ctx, "c1", 0)
		if len(c1) != 3 || c1[0].ID != "W0" || c1[2].Payload[0] != 'e' {
			t.Fatalf("%s: %v", name, c1)
		}
		recent, _ := st.ListWSMessages(ctx, "", 2)
		if len(recent) != 2 || recent[1].ID != "W4" {
			t.Fatalf("%s: recent %v", name, recent)
		}
		_ = st.ClearFlows(ctx)
		if left, _ := st.ListWSMessages(ctx, "", 0); len(left) != 0 {
			t.Fatalf("%s: ws frames survive ClearFlows", name)
		}
	}
}

// An existing v2 database (bodies inline in flows) must migrate: bodies move
// to flow_bodies, metadata columns are backfilled and FTS finds old content.
func TestMigrationFromV2MovesBodies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v2.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaV1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaV2); err != nil {
		t.Fatal(err)
	}
	for v := 1; v <= 2; v++ {
		_, _ = db.Exec(`INSERT INTO schema_migrations VALUES (?, '2026-01-01')`, v)
	}
	_, err = db.Exec(`INSERT INTO flows (id, start_time, host, state, req_method, req_url, req_headers, req_body, resp_status, resp_headers, resp_body)
		VALUES ('01JOLD', '2026-01-01T00:00:00Z', 'old.example', 'completed', 'GET', 'https://old.example/legacy/page?q=1',
		'{"Accept":["*/*"]}', NULL, 200, '{"Content-Type":["text/html; charset=utf-8"]}', ?)`, []byte("<html>legacy-marker</html>"))
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, err := NewSQLiteStore(path)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	got, err := st.GetFlow(ctx, "01JOLD")
	if err != nil || got == nil {
		t.Fatalf("GetFlow: %v", err)
	}
	if string(got.Response.Body) != "<html>legacy-marker</html>" {
		t.Fatalf("body = %q", got.Response.Body)
	}
	page, err := st.QueryFlows(ctx, FlowQuery{Filter: query.MustParse(`resp~legacy-marker mime:html path:/legacy`)})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 || page.Flows[0].RespLen != len("<html>legacy-marker</html>") {
		t.Fatalf("migrated flow not searchable: %+v", page.Flows)
	}
	var cols int
	_ = st.db.QueryRow(`SELECT count(*) FROM pragma_table_info('flows') WHERE name IN ('req_body','resp_body')`).Scan(&cols)
	if cols != 0 {
		t.Fatal("old body columns were not dropped")
	}
}
