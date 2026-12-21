package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TsaH0/ouroboros/internal/blob"
	"github.com/TsaH0/ouroboros/internal/model"
)

// schemaV3 splits bodies out of the flows table, adds list-level metadata
// columns, the FTS5 trigram index, WebSocket frames and findings.
const schemaV3 = `
ALTER TABLE flows ADD COLUMN source TEXT NOT NULL DEFAULT 'proxy';
ALTER TABLE flows ADD COLUMN protocol TEXT NOT NULL DEFAULT '';
ALTER TABLE flows ADD COLUMN parent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE flows ADD COLUMN tls_json TEXT NOT NULL DEFAULT '';
ALTER TABLE flows ADD COLUMN path TEXT NOT NULL DEFAULT '';
ALTER TABLE flows ADD COLUMN mime TEXT NOT NULL DEFAULT '';
ALTER TABLE flows ADD COLUMN req_len INTEGER NOT NULL DEFAULT 0;
ALTER TABLE flows ADD COLUMN resp_len INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_flows_source ON flows(source);
CREATE INDEX IF NOT EXISTS idx_flows_status ON flows(resp_status);

CREATE TABLE IF NOT EXISTS flow_bodies (
    flow_id TEXT PRIMARY KEY REFERENCES flows(id) ON DELETE CASCADE,
    codec TEXT NOT NULL DEFAULT 'none',
    req_body BLOB,
    resp_body BLOB,
    req_raw BLOB,
    resp_raw BLOB
);

CREATE VIRTUAL TABLE IF NOT EXISTS flows_fts USING fts5(
    url, req, resp,
    content='', contentless_delete=1, tokenize='trigram'
);

CREATE TABLE IF NOT EXISTS ws_messages (
    id TEXT PRIMARY KEY,
    conn_id TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL,
    opcode INTEGER NOT NULL,
    codec TEXT NOT NULL DEFAULT 'none',
    payload BLOB,
    truncated INTEGER NOT NULL DEFAULT 0,
    time TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ws_conn ON ws_messages(conn_id, id);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    dedup_key TEXT NOT NULL UNIQUE,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    confidence TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    flow_ids TEXT NOT NULL DEFAULT '[]',
    evidence TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity_rank DESC, created_at);
`

// migrateV3Bodies moves every existing body into flow_bodies (compressed),
// backfills the new metadata columns and builds the FTS index, then drops the
// old body columns so the flows table stays lean.
func migrateV3Bodies(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT rowid, id, COALESCE(req_url,''), req_headers, req_body, resp_headers, resp_body FROM flows`)
	if err != nil {
		return err
	}
	type old struct {
		rowid             int64
		id, url           string
		reqHdr, respHdr   sql.NullString
		reqBody, respBody []byte
	}
	var all []old
	for rows.Next() {
		var o old
		if err := rows.Scan(&o.rowid, &o.id, &o.url, &o.reqHdr, &o.reqBody, &o.respHdr, &o.respBody); err != nil {
			rows.Close()
			return err
		}
		all = append(all, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range all {
		req := &model.Message{URL: o.url, Body: o.reqBody}
		resp := &model.Message{Body: o.respBody}
		if o.reqHdr.Valid {
			_ = json.Unmarshal([]byte(o.reqHdr.String), &req.Headers)
		}
		if o.respHdr.Valid {
			_ = json.Unmarshal([]byte(o.respHdr.String), &resp.Headers)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE flows SET path=?, mime=?, req_len=?, resp_len=? WHERE rowid=?`,
			model.PathOf(o.url), model.MIMEOf(resp.Headers), len(o.reqBody), len(o.respBody), o.rowid); err != nil {
			return err
		}
		if err := writeBodies(ctx, tx, o.id, req, resp); err != nil {
			return err
		}
		if err := writeFTS(ctx, tx, o.rowid, req, resp); err != nil {
			return err
		}
	}
	for _, stmt := range []string{
		`ALTER TABLE flows DROP COLUMN req_body`,
		`ALTER TABLE flows DROP COLUMN resp_body`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// encodePair compresses the four stored blobs of a flow under one codec
// column: zstd for all of them when any compresses, otherwise none.
func encodePair(a, b, c, d []byte) (string, [4][]byte) {
	in := [4][]byte{a, b, c, d}
	anyZstd := false
	for _, x := range in {
		if codec, _ := blob.Encode(x); codec == blob.CodecZstd {
			anyZstd = true
			break
		}
	}
	if !anyZstd {
		return blob.CodecNone, in
	}
	var out [4][]byte
	for i, x := range in {
		out[i] = blob.EncodeZstd(x)
	}
	return blob.CodecZstd, out
}

func writeBodies(ctx context.Context, ex execer, id string, req, resp *model.Message) error {
	var rb, sb, rr, sr []byte
	if req != nil {
		rb, rr = req.Body, req.Raw
	}
	if resp != nil {
		sb, sr = resp.Body, resp.Raw
	}
	if rb == nil && sb == nil && rr == nil && sr == nil {
		_, err := ex.ExecContext(ctx, `DELETE FROM flow_bodies WHERE flow_id=?`, id)
		return err
	}
	codec, enc := encodePair(rb, sb, rr, sr)
	_, err := ex.ExecContext(ctx, `INSERT INTO flow_bodies (flow_id, codec, req_body, resp_body, req_raw, resp_raw)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(flow_id) DO UPDATE SET codec=excluded.codec, req_body=excluded.req_body,
		resp_body=excluded.resp_body, req_raw=excluded.req_raw, resp_raw=excluded.resp_raw`,
		id, codec, enc[0], enc[1], enc[2], enc[3])
	return err
}

func writeFTS(ctx context.Context, ex execer, rowid int64, req, resp *model.Message) error {
	if _, err := ex.ExecContext(ctx, `DELETE FROM flows_fts WHERE rowid=?`, rowid); err != nil {
		return err
	}
	url := ""
	if req != nil {
		url = req.URL
	}
	_, err := ex.ExecContext(ctx, `INSERT INTO flows_fts (rowid, url, req, resp) VALUES (?,?,?,?)`,
		rowid, url, ftsText(req), ftsText(resp))
	return err
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// --- Flows ---

const flowMetaCols = `id, start_time, duration_ns, client_addr, server_addr,
	scheme, host, port, state, error, scope_status, tags, notes,
	source, protocol, parent_id, tls_json, path, mime, req_len, resp_len,
	req_method, req_url, req_version, req_headers,
	resp_status, resp_version, resp_headers`

// SaveFlow upserts the flow's metadata, bodies and FTS row in one
// transaction. It is an UPSERT, not INSERT OR REPLACE: a replace would give
// the row a new rowid (orphaning its FTS entry) and cascade-delete its bodies.
func (s *SQLiteStore) SaveFlow(ctx context.Context, f *model.Flow) error {
	sum := model.Summarize(f)
	reqHdr, respHdr := headersJSON(f.Request), headersJSON(f.Response)
	tagsJSON, _ := json.Marshal(f.Tags)
	if f.Tags == nil {
		tagsJSON = []byte("[]")
	}
	tlsJSON := ""
	if f.TLS != nil {
		b, _ := json.Marshal(f.TLS)
		tlsJSON = string(b)
	}
	var reqMethod, reqURL, reqVer sql.NullString
	if f.Request != nil {
		reqMethod = sql.NullString{String: f.Request.Method, Valid: true}
		reqURL = sql.NullString{String: f.Request.URL, Valid: true}
		reqVer = sql.NullString{String: f.Request.HTTPVersion, Valid: true}
	}
	var respStatus sql.NullInt64
	var respVer sql.NullString
	if f.Response != nil {
		respStatus = sql.NullInt64{Int64: int64(f.Response.StatusCode), Valid: true}
		respVer = sql.NullString{String: f.Response.HTTPVersion, Valid: true}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var rowid int64
	err = tx.QueryRowContext(ctx, `INSERT INTO flows (`+flowMetaCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			start_time=excluded.start_time, duration_ns=excluded.duration_ns,
			client_addr=excluded.client_addr, server_addr=excluded.server_addr,
			scheme=excluded.scheme, host=excluded.host, port=excluded.port,
			state=excluded.state, error=excluded.error, scope_status=excluded.scope_status,
			tags=excluded.tags, notes=excluded.notes, source=excluded.source,
			protocol=excluded.protocol, parent_id=excluded.parent_id, tls_json=excluded.tls_json,
			path=excluded.path, mime=excluded.mime, req_len=excluded.req_len, resp_len=excluded.resp_len,
			req_method=excluded.req_method, req_url=excluded.req_url, req_version=excluded.req_version,
			req_headers=excluded.req_headers, resp_status=excluded.resp_status,
			resp_version=excluded.resp_version, resp_headers=excluded.resp_headers
		RETURNING rowid`,
		f.ID, f.StartTime.UTC().Format(time.RFC3339Nano), f.Duration.Nanoseconds(),
		f.ClientAddr, f.ServerAddr, f.Scheme, f.Host, f.Port, string(f.State), f.Error,
		string(f.ScopeStatus), string(tagsJSON), f.Notes,
		string(f.EffectiveSource()), string(f.Protocol), f.ParentFlowID, tlsJSON,
		sum.Path, sum.MIME, sum.ReqLen, sum.RespLen,
		reqMethod, reqURL, reqVer, reqHdr,
		respStatus, respVer, respHdr,
	).Scan(&rowid)
	if err != nil {
		return err
	}
	if err := writeBodies(ctx, tx, f.ID, f.Request, f.Response); err != nil {
		return err
	}
	if err := writeFTS(ctx, tx, rowid, f.Request, f.Response); err != nil {
		return err
	}
	return tx.Commit()
}

func headersJSON(m *model.Message) sql.NullString {
	if m == nil {
		return sql.NullString{}
	}
	b, _ := json.Marshal(m.Headers)
	return sql.NullString{String: string(b), Valid: true}
}

func (s *SQLiteStore) GetFlow(ctx context.Context, id string) (*model.Flow, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+flowMetaCols+`,
		COALESCE(b.codec,'none'), b.req_body, b.resp_body, b.req_raw, b.resp_raw
		FROM flows LEFT JOIN flow_bodies b ON b.flow_id = flows.id WHERE flows.id = ?`, id)
	f, err := scanFullFlow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return f, err
}

func (s *SQLiteStore) ListFlows(ctx context.Context) ([]*model.Flow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+flowMetaCols+`,
		COALESCE(b.codec,'none'), b.req_body, b.resp_body, b.req_raw, b.resp_raw
		FROM flows LEFT JOIN flow_bodies b ON b.flow_id = flows.id ORDER BY flows.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var flows []*model.Flow
	for rows.Next() {
		f, err := scanFullFlow(rows)
		if err != nil {
			return nil, err
		}
		flows = append(flows, f)
	}
	return flows, rows.Err()
}

func (s *SQLiteStore) ListRecentFlows(ctx context.Context, limit int) ([]*model.Flow, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+summaryCols+` FROM flows ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Flow
	for rows.Next() {
		sum, err := scanSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sum.PartialFlow())
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

const summaryCols = `id, start_time, duration_ns, scheme, host,
	COALESCE(req_method,''), COALESCE(req_url,''), path, COALESCE(resp_status,0),
	req_len, resp_len, mime, source, protocol, scope_status, state, error, tags, notes, parent_id`

func scanSummary(row scannable) (model.FlowSummary, error) {
	var s model.FlowSummary
	var start, src, proto, scopeSt, state, tags string
	var dur int64
	if err := row.Scan(&s.ID, &start, &dur, &s.Scheme, &s.Host, &s.Method, &s.URL, &s.Path,
		&s.Status, &s.ReqLen, &s.RespLen, &s.MIME, &src, &proto, &scopeSt, &state,
		&s.Error, &tags, &s.Notes, &s.ParentID); err != nil {
		return s, err
	}
	s.StartTime, _ = time.Parse(time.RFC3339Nano, start)
	s.Duration = time.Duration(dur)
	s.Source = model.Source(src)
	s.Protocol = model.Protocol(proto)
	s.ScopeStatus = model.ScopeStatus(scopeSt)
	s.State = model.FlowState(state)
	_ = json.Unmarshal([]byte(tags), &s.Tags)
	return s, nil
}

func (s *SQLiteStore) QueryFlows(ctx context.Context, q FlowQuery) (*FlowPage, error) {
	where, args, err := q.Filter.SQL()
	if err != nil {
		return nil, err
	}
	limit := pageLimit(q.Limit)
	order := "DESC"
	cmp := "<"
	if q.Ascending {
		order, cmp = "ASC", ">"
	}
	if q.Cursor != "" {
		where += " AND flows.id " + cmp + " ?"
		args = append(args, q.Cursor)
	}
	args = append(args, limit+1)
	rows, err := s.db.QueryContext(ctx, `SELECT `+summaryCols+` FROM flows WHERE `+where+
		` ORDER BY flows.id `+order+` LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("query flows: %w", err)
	}
	defer rows.Close()
	page := &FlowPage{}
	for rows.Next() {
		sum, err := scanSummary(rows)
		if err != nil {
			return nil, err
		}
		page.Flows = append(page.Flows, sum)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(page.Flows) > limit {
		page.Flows = page.Flows[:limit]
		page.Next = page.Flows[limit-1].ID
	}
	return page, nil
}

func (s *SQLiteStore) DeleteFlow(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM flows_fts WHERE rowid = (SELECT rowid FROM flows WHERE id = ?)`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM flows WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) ClearFlows(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		`DELETE FROM flow_bodies`,
		`DELETE FROM flows`,
		`INSERT INTO flows_fts(flows_fts) VALUES('delete-all')`,
		`DELETE FROM analyses`,
		`DELETE FROM ws_messages`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := s.compact(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrNotCompacted, err)
	}
	return nil
}

// ErrNotCompacted is returned by ClearFlows when the flows are deleted but
// their bytes may still be in the database file.
var ErrNotCompacted = errors.New("history deleted, but the database file could not be compacted")

// compact rewrites the database so that deleted rows, which SQLite only marks
// as free, are gone from the file and its write-ahead log. It renumbers the
// rowids that flows_fts refers to, so flows must be empty.
func (s *SQLiteStore) compact(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `VACUUM`); err != nil {
		return err
	}
	var busy, logged, moved int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logged, &moved); err != nil {
		return err
	}
	if busy != 0 {
		return errors.New("another process is reading it")
	}
	return nil
}

type scannable interface {
	Scan(dest ...any) error
}

func scanFullFlow(row scannable) (*model.Flow, error) {
	var (
		f                                  model.Flow
		startStr, stateStr, scopeStr       string
		tagsJSON, src, proto, tlsJSON      string
		path, mime                         string
		reqLen, respLen                    int
		durNS                              int64
		reqMethod, reqURL, reqVer, reqHdr  sql.NullString
		respStatus                         sql.NullInt64
		respVer, respHdr                   sql.NullString
		codec                              string
		reqBody, respBody, reqRaw, respRaw []byte
	)
	if err := row.Scan(
		&f.ID, &startStr, &durNS, &f.ClientAddr, &f.ServerAddr,
		&f.Scheme, &f.Host, &f.Port, &stateStr, &f.Error, &scopeStr, &tagsJSON, &f.Notes,
		&src, &proto, &f.ParentFlowID, &tlsJSON, &path, &mime, &reqLen, &respLen,
		&reqMethod, &reqURL, &reqVer, &reqHdr,
		&respStatus, &respVer, &respHdr,
		&codec, &reqBody, &respBody, &reqRaw, &respRaw,
	); err != nil {
		return nil, err
	}
	f.StartTime, _ = time.Parse(time.RFC3339Nano, startStr)
	f.Duration = time.Duration(durNS)
	f.State = model.FlowState(stateStr)
	f.ScopeStatus = model.ScopeStatus(scopeStr)
	f.Source = model.Source(src)
	f.Protocol = model.Protocol(proto)
	_ = json.Unmarshal([]byte(tagsJSON), &f.Tags)
	if tlsJSON != "" {
		f.TLS = &model.TLSInfo{}
		_ = json.Unmarshal([]byte(tlsJSON), f.TLS)
	}
	dec := func(b []byte) ([]byte, error) { return blob.Decode(codec, b) }
	var err error
	if reqMethod.Valid {
		f.Request = &model.Message{Method: reqMethod.String, URL: reqURL.String, HTTPVersion: reqVer.String}
		if reqHdr.Valid {
			_ = json.Unmarshal([]byte(reqHdr.String), &f.Request.Headers)
		}
		if f.Request.Body, err = dec(reqBody); err != nil {
			return nil, err
		}
		if f.Request.Raw, err = dec(reqRaw); err != nil {
			return nil, err
		}
	}
	if respStatus.Valid {
		f.Response = &model.Message{StatusCode: int(respStatus.Int64), HTTPVersion: respVer.String}
		if respHdr.Valid {
			_ = json.Unmarshal([]byte(respHdr.String), &f.Response.Headers)
		}
		if f.Response.Body, err = dec(respBody); err != nil {
			return nil, err
		}
		if f.Response.Raw, err = dec(respRaw); err != nil {
			return nil, err
		}
	}
	return &f, nil
}

// --- WebSockets ---

func (s *SQLiteStore) SaveWSMessage(ctx context.Context, m *model.WSMessage) error {
	codec, payload := blob.Encode(m.Payload)
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO ws_messages (id, conn_id, host, direction, opcode, codec, payload, truncated, time)
		VALUES (?,?,?,?,?,?,?,?,?)`, m.ID, m.ConnID, m.Host, string(m.Direction), m.Opcode, codec, payload,
		boolToInt(m.Truncated), m.Time.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *SQLiteStore) ListWSMessages(ctx context.Context, connID string, limit int) ([]*model.WSMessage, error) {
	limit = pageLimit(limit)
	var rows *sql.Rows
	var err error
	if connID == "" {
		rows, err = s.db.QueryContext(ctx, `SELECT id, conn_id, host, direction, opcode, codec, payload, truncated, time
			FROM ws_messages ORDER BY id DESC LIMIT ?`, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT id, conn_id, host, direction, opcode, codec, payload, truncated, time
			FROM ws_messages WHERE conn_id = ? ORDER BY id DESC LIMIT ?`, connID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.WSMessage
	for rows.Next() {
		var m model.WSMessage
		var dir, codec, ts string
		var trunc int
		var payload []byte
		if err := rows.Scan(&m.ID, &m.ConnID, &m.Host, &dir, &m.Opcode, &codec, &payload, &trunc, &ts); err != nil {
			return nil, err
		}
		m.Direction = model.WSDirection(dir)
		m.Truncated = trunc != 0
		m.Time, _ = time.Parse(time.RFC3339Nano, ts)
		if m.Payload, err = blob.Decode(codec, payload); err != nil {
			return nil, err
		}
		out = append(out, &m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// --- Findings ---

const findingCols = `id, check_id, title, severity, confidence, host, url, flow_ids,
	evidence, detail, remediation, source, status, notes, created_at`

// maxEvidenceFlows bounds the flow IDs kept per deduplicated finding.
const maxEvidenceFlows = 20

func (s *SQLiteStore) SaveFinding(ctx context.Context, f *model.Finding) (bool, error) {
	if f.Status == "" {
		f.Status = model.FindingOpen
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now()
	}
	ids, _ := json.Marshal(f.FlowIDs)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var existingID, existingIDs string
	err = tx.QueryRowContext(ctx, `SELECT id, flow_ids FROM findings WHERE dedup_key = ?`, f.DedupKey()).Scan(&existingID, &existingIDs)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = tx.ExecContext(ctx, `INSERT INTO findings (`+findingCols+`, dedup_key, severity_rank)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			f.ID, f.CheckID, f.Title, string(f.Severity), string(f.Confidence), f.Host, f.URL, string(ids),
			f.Evidence, f.Detail, f.Remediation, f.Source, string(f.Status), f.Notes,
			f.CreatedAt.UTC().Format(time.RFC3339Nano), f.DedupKey(), f.Severity.Rank())
		if err != nil {
			return false, err
		}
		return true, tx.Commit()
	case err != nil:
		return false, err
	}
	var have []string
	_ = json.Unmarshal([]byte(existingIDs), &have)
	merged := mergeIDs(have, f.FlowIDs, maxEvidenceFlows)
	if len(merged) != len(have) {
		b, _ := json.Marshal(merged)
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET flow_ids = ? WHERE id = ?`, string(b), existingID); err != nil {
			return false, err
		}
	}
	f.ID = existingID
	return false, tx.Commit()
}

func mergeIDs(have, add []string, max int) []string {
	seen := make(map[string]bool, len(have))
	for _, id := range have {
		seen[id] = true
	}
	out := append([]string(nil), have...)
	for _, id := range add {
		if len(out) >= max {
			break
		}
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func (s *SQLiteStore) ListFindings(ctx context.Context, ff FindingFilter) ([]*model.Finding, error) {
	where := []string{"1=1"}
	var args []any
	if ff.MinSeverity != "" {
		where = append(where, "severity_rank >= ?")
		args = append(args, ff.MinSeverity.Rank())
	}
	if ff.Status != "" {
		where = append(where, "status = ?")
		args = append(args, string(ff.Status))
	}
	if ff.Host != "" {
		where = append(where, `lower(host) LIKE lower(?) ESCAPE '\'`)
		args = append(args, "%"+strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(ff.Host)+"%")
	}
	limit := ff.Limit
	if limit <= 0 {
		limit = 500
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingCols+` FROM findings WHERE `+strings.Join(where, " AND ")+
		` ORDER BY severity_rank DESC, created_at DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Finding
	for rows.Next() {
		var f model.Finding
		var sev, conf, ids, status, created string
		if err := rows.Scan(&f.ID, &f.CheckID, &f.Title, &sev, &conf, &f.Host, &f.URL, &ids,
			&f.Evidence, &f.Detail, &f.Remediation, &f.Source, &status, &f.Notes, &created); err != nil {
			return nil, err
		}
		f.Severity = model.Severity(sev)
		f.Confidence = model.Confidence(conf)
		f.Status = model.FindingStatus(status)
		_ = json.Unmarshal([]byte(ids), &f.FlowIDs)
		f.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, &f)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateFinding(ctx context.Context, id string, status model.FindingStatus, notes string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET status = ?, notes = ? WHERE id = ?`, string(status), notes, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("finding %s not found", id)
	}
	return nil
}

func (s *SQLiteStore) ClearFindings(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM findings`)
	return err
}
