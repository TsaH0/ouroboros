package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/query"
	"github.com/TsaH0/ouroboros/internal/scope"
)

func respFlow(id, u string, h map[string][]string, body []byte) *model.Flow {
	return &model.Flow{ID: id, StartTime: time.Now(), Scheme: "https", Host: hostOf(u), State: model.FlowCompleted,
		Request: &model.Message{Method: "GET", URL: u}, Response: &model.Message{StatusCode: 200, Headers: h, Body: body}}
}

// hits returns the IDs both stores find for q, failing when they disagree.
func hits(t *testing.T, flows []*model.Flow, q string) string {
	t.Helper()
	ctx := context.Background()
	res := map[string]string{}
	for name, st := range map[string]Store{"sqlite": newTempSQLite(t), "memory": NewMemoryStore()} {
		for _, f := range flows {
			if err := st.SaveFlow(ctx, f); err != nil {
				t.Fatal(err)
			}
		}
		pq, err := query.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		page, err := st.QueryFlows(ctx, FlowQuery{Filter: pq})
		if err != nil {
			t.Fatalf("%s %s: %v", name, q, err)
		}
		for _, f := range flows {
			for _, row := range page.Flows {
				if row.ID == f.ID {
					res[name] += f.ID
				}
			}
		}
	}
	if res["sqlite"] != res["memory"] {
		t.Errorf("%s: sqlite finds %q, memory finds %q", q, res["sqlite"], res["memory"])
	}
	return res["sqlite"]
}

func TestSearchAgreesOnEveryStore(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(strings.Repeat("filler ", 100) + "needle-in-gzip"))
	zw.Close()
	flows := []*model.Flow{
		respFlow("A", "https://a.test/app.js?v=1", map[string][]string{"Content-Encoding": {"gzip"}}, gz.Bytes()),
		respFlow("B", "https://a.test/dl?file=x.js", map[string][]string{"Content-Type": {`text/html; x="1"`}, "X-Tag": {"<b>&"}}, nil),
		respFlow("C", "https://a.test/a[1]/b", nil, []byte(strings.Repeat("ж", ftsMaxBody)+"tail")),
		respFlow("D", "https://a.test/a1/b", nil, nil),
	}
	for q, want := range map[string]string{
		"body~needle-in-gzip":              "A",
		"ext:js":                           "A",
		"path:/a[1]/*":                     "C",
		"path:*/b":                         "CD",
		"url:*a?/b":                        "D",
		`header~"content-type: text/html"`: "B",
		`header~"x-tag: <b>&"`:             "B",
		"header~nothing":                   "",
	} {
		if got := hits(t, flows, q); got != want {
			t.Errorf("%s = %q, want %q", q, got, want)
		}
	}
}

// The end of an indexed body was trimmed byte by byte until its last three
// bytes were ASCII, which removed whole Cyrillic or emoji texts.
func TestLongNonASCIIBodiesAreIndexed(t *testing.T) {
	for _, r := range []string{"ж", "世", "😀"} {
		text := ftsText(&model.Message{Body: []byte("x" + strings.Repeat(r, ftsMaxBody))})
		if len(text) < ftsMaxBody-4 {
			t.Errorf("%s: %d bytes indexed, want about %d", r, len(text), ftsMaxBody)
		}
	}
}

func TestDatabaseIsPrivateAndPathIsLiteral(t *testing.T) {
	path := filepath.Join(t.TempDir(), "50% a?b#c.db")
	s, err := NewSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("the database was created somewhere else: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o; captured credentials must not be readable by others", fi.Mode().Perm())
	}
}

func TestClearedTrafficLeavesTheFile(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "x.db")
	s, err := NewSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := range 20 {
		f := respFlow(string(rune('A'+i)), "https://a.test/?token=WIPE-ME-PLEASE", nil, nil)
		if err := s.SaveFlow(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ClearFlows(ctx); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal"} {
		if b, _ := os.ReadFile(path + suffix); bytes.Contains(b, []byte("WIPE-ME-PLEASE")) {
			t.Errorf("x.db%s still holds wiped traffic", suffix)
		}
	}
}

func TestPresetNamesAndDeletion(t *testing.T) {
	ctx := context.Background()
	for name, st := range map[string]Store{"sqlite": newTempSQLite(t), "memory": NewMemoryStore()} {
		t.Run(name, func(t *testing.T) {
			m := scope.NewManager(st)
			rule := func(host string) scope.Rule {
				return scope.Rule{Kind: scope.RuleKindHost, Pattern: host, MatchMode: scope.MatchModeLiteral, Action: scope.ActionInclude, Enabled: true}
			}
			if _, err := m.AddRule(ctx, rule("global.test")); err != nil {
				t.Fatal(err)
			}
			p, err := m.CreatePreset(ctx, "client")
			if err != nil {
				t.Fatal(err)
			}
			if err := m.ActivatePreset(ctx, p.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := m.AddRule(ctx, rule("client.test")); err != nil {
				t.Fatal(err)
			}
			// A second preset of that name replaced the first and orphaned its rules.
			if _, err := m.CreatePreset(ctx, "Client"); err == nil {
				t.Fatal("a duplicate preset name was accepted")
			}
			if err := m.DeletePreset(ctx, p.ID); err != nil {
				t.Fatal(err)
			}
			rules := m.Rules()
			if len(rules) != 1 || rules[0].Pattern != "global.test" || m.HostStatus("client.test") == model.ScopeInScope {
				t.Fatalf("rules after deleting the active preset = %+v, want the global rule", rules)
			}
		})
	}
}

// Random queries over random flows must find the same flows in both stores:
// the live view filters in memory, history filters in SQL.
func TestRandomQueriesAgree(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	pick := func(xs ...string) string { return xs[rng.IntN(len(xs))] }
	word := func() string {
		return pick("abc", "a_c", "a%c", "x[1]", "a.js", "A-B", `q"q`, `b\c`, "it's", "100%", "zed")
	}
	ctx := context.Background()
	sq, mem := newTempSQLite(t), NewMemoryStore()
	for i := range 60 {
		u := "https://" + pick("a.test", "b.test:8443", "[::1]:9") + "/" + url.PathEscape(word()) + pick("", "/", "/x.JS", "/y.tar.gz")
		if rng.IntN(2) == 0 {
			u += "?k=" + url.QueryEscape(word())
		}
		f := respFlow(fmt.Sprintf("F%03d", i), u, map[string][]string{pick("Content-Type", "X-A"): {pick("text/html; a=b", "application/json", word())}}, []byte(word()+" "+word()))
		f.Request.Method = pick("GET", "post", "PUT")
		f.Request.Headers = map[string][]string{"X-R": {word(), word()}}
		f.Response.StatusCode = 100 * (1 + rng.IntN(5))
		f.Source = model.Source(pick("", "proxy", "repeater"))
		f.Protocol = model.Protocol(pick("", "h2", "ws"))
		f.ScopeStatus = model.ScopeStatus(pick("", "in_scope", "out_of_scope", "unknown"))
		f.Tags = [][]string{nil, {word()}, {"edited", word()}}[rng.IntN(3)]
		f.Notes, f.Error = pick("", "n"), pick("", "boom")
		if rng.IntN(8) == 0 {
			f.Response = nil
		}
		for _, st := range []Store{sq, mem} {
			if err := st.SaveFlow(ctx, f); err != nil {
				t.Fatal(err)
			}
		}
	}
	quote := func(s string) string { return strconv.Quote(s) }
	term := func() string {
		glob := pick("", "*", "?") + word() + pick("", "*", "?")
		return pick("", "-") + pick(
			"host:"+quote(pick("a.test", "*.test", "b.*", "[::1]*", "TEST")), "path:"+quote(glob), "url:"+quote(glob),
			"method:"+pick("get", "POST,put"), "status:"+pick("2xx", ">=300", "100-200", "<400", "0"), "size:"+pick(">5", "0", "3-9"),
			"in:"+pick("scope", "out", "unknown"), "source:"+pick("proxy", "Repeater,proxy"), "proto:"+pick("h2", "ws,h2"),
			"mime:"+quote(pick("html", "*json", "a")), "ext:"+pick("js", ".JS,gz", "tar.gz", "x"), "tag:"+quote(pick("edited", word())),
			"has:"+pick("response", "error", "notes", "tags"), "id:"+pick("F00", "f01", "F059"), "state:Completed",
			"header~"+quote(pick(word(), "x-r: a", "Content-Type: text")), "req~"+quote(word()), "resp~"+quote(word()), "any~"+quote(word()), quote(word()))
	}
	for range 3000 {
		q := term()
		for range rng.IntN(3) {
			q += " " + term()
		}
		pq, err := query.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		var got [2][]string
		for i, st := range []Store{sq, mem} {
			page, err := st.QueryFlows(ctx, FlowQuery{Filter: pq, Limit: 500})
			if err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			for _, row := range page.Flows {
				got[i] = append(got[i], row.ID)
			}
		}
		if !slices.Equal(got[0], got[1]) {
			t.Fatalf("%s\nsqlite: %v\nmemory: %v", q, got[0], got[1])
		}
	}
}
