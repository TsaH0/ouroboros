package query

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/TsaH0/ouroboros/internal/model"
)

// MinTextLen is the shortest full-text needle the FTS5 trigram index can
// answer. Shorter body searches are rejected with an explicit error.
const MinTextLen = 3

// SQL compiles q to a WHERE clause over the flows table (aliased as no
// alias) and its flows_fts index. The clause is "1=1" for an empty query.
// Values are always bound parameters; LIKE patterns escape % and _.
func (q *Query) SQL() (string, []any, error) {
	if q.Empty() {
		return "1=1", nil, nil
	}
	var parts []string
	var args []any
	for _, t := range q.Terms {
		clause, a, err := t.sql()
		if err != nil {
			return "", nil, err
		}
		if t.Negate {
			clause = "NOT (" + clause + ")"
		}
		parts = append(parts, clause)
		args = append(args, a...)
	}
	return strings.Join(parts, " AND "), args, nil
}

func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// likePattern turns a glob (with * and ?) or a plain needle (substring) into a
// LIKE pattern.
func likePattern(v string) string {
	if strings.ContainsAny(v, "*?") {
		e := likeEscape(v)
		e = strings.ReplaceAll(e, "*", "%")
		e = strings.ReplaceAll(e, "?", "_")
		return e
	}
	return "%" + likeEscape(v) + "%"
}

func like(col, v string) (string, []any) {
	return fmt.Sprintf(`lower(COALESCE(%s,'')) LIKE lower(?) ESCAPE '\'`, col), []any{likePattern(v)}
}

// headerLike matches a needle against each "Name: value" line of a column that
// holds headers as a JSON object of arrays.
func headerLike(col, v string) (string, []any) {
	return fmt.Sprintf(`EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(%s) THEN %s ELSE '{}' END) h, json_each(h.value) v
		WHERE lower(h.key || ': ' || v.value) LIKE lower(?) ESCAPE '\')`, col, col), []any{"%" + likeEscape(v) + "%"}
}

// ftsPhrase quotes a needle as an FTS5 string literal.
func ftsPhrase(v string) string {
	return `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
}

func fts(columns, v string) (string, []any) {
	return `flows.rowid IN (SELECT rowid FROM flows_fts WHERE flows_fts MATCH ?)`,
		[]any{"{" + columns + "} : " + ftsPhrase(v)}
}

func (t Term) sql() (string, []any, error) {
	if t.Op == '~' || t.Field == "" {
		short := utf8.RuneCountInString(t.Value) < MinTextLen
		switch t.Field {
		case "":
			c, a := like("req_url", t.Value)
			if short {
				return c, a, nil
			}
			f, fa := fts("url req resp", t.Value)
			return "(" + c + " OR " + f + ")", append(a, fa...), nil
		case "header":
			c1, a1 := headerLike("req_headers", t.Value)
			c2, a2 := headerLike("resp_headers", t.Value)
			return "(" + c1 + " OR " + c2 + ")", append(a1, a2...), nil
		}
		if short {
			return "", nil, fmt.Errorf("%s~ needs at least %d characters", t.Field, MinTextLen)
		}
		switch t.Field {
		case "body":
			f, a := fts("req resp", t.Value)
			return f, a, nil
		case "any":
			f, a := fts("url req resp", t.Value)
			return f, a, nil
		case "req":
			f, a := fts("url req", t.Value)
			return f, a, nil
		case "resp":
			f, a := fts("resp", t.Value)
			return f, a, nil
		}
		return "", nil, fmt.Errorf("unsupported text field %q", t.Field)
	}
	switch t.Field {
	case "host":
		c, a := like("host", t.Value)
		return c, a, nil
	case "path":
		c, a := like("path", t.Value)
		return c, a, nil
	case "url":
		c, a := like("req_url", t.Value)
		return c, a, nil
	case "mime":
		c, a := like("mime", t.Value)
		return c, a, nil
	case "method":
		return inList("upper(COALESCE(req_method,''))", splitList(t.Value), strings.ToUpper)
	case "source":
		return inList("CASE WHEN source='' THEN 'proxy' ELSE source END", splitList(t.Value), strings.ToLower)
	case "proto":
		return inList("protocol", splitList(t.Value), strings.ToLower)
	case "status":
		return "COALESCE(resp_status,0) BETWEEN ? AND ?", []any{t.lo, t.hi}, nil
	case "size":
		return "resp_len BETWEEN ? AND ?", []any{t.lo, t.hi}, nil
	case "in":
		if t.Value == string(model.ScopeUnknown) {
			return "(scope_status = '' OR scope_status = ?)", []any{t.Value}, nil
		}
		return "scope_status = ?", []any{t.Value}, nil
	case "state":
		return "lower(state) = lower(?)", []any{t.Value}, nil
	case "tag":
		return `EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(tags) THEN tags ELSE '[]' END) WHERE lower(value) = lower(?))`,
			[]any{t.Value}, nil
	case "id":
		return `id LIKE ? ESCAPE '\'`, []any{likeEscape(strings.ToUpper(t.Value)) + "%"}, nil
	case "ext":
		var ors []string
		var args []any
		for _, e := range splitList(t.Value) {
			e = likeEscape(strings.TrimPrefix(strings.ToLower(e), "."))
			ors = append(ors, `lower(substr(path, 1, instr(path || '?', '?') - 1)) LIKE ? ESCAPE '\'`)
			args = append(args, "%."+e)
		}
		return "(" + strings.Join(ors, " OR ") + ")", args, nil
	case "has":
		switch t.Value {
		case "response", "resp":
			return "COALESCE(resp_status,0) > 0", nil, nil
		case "error":
			return "error <> ''", nil, nil
		case "notes":
			return "notes <> ''", nil, nil
		case "tags":
			return "tags NOT IN ('', '[]', 'null')", nil, nil
		}
	}
	return "", nil, fmt.Errorf("unsupported field %q", t.Field)
}

func inList(col string, vals []string, norm func(string) string) (string, []any, error) {
	if len(vals) == 0 {
		return "", nil, fmt.Errorf("empty list")
	}
	ph := make([]string, len(vals))
	args := make([]any, len(vals))
	for i, v := range vals {
		ph[i] = "?"
		args[i] = norm(v)
	}
	return col + " IN (" + strings.Join(ph, ",") + ")", args, nil
}
