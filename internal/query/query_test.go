package query

import (
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
)

func flow() *model.Flow {
	return &model.Flow{
		ID: "01FLOW", StartTime: time.Now(), Scheme: "https", Host: "api.example.com", State: model.FlowCompleted,
		ScopeStatus: model.ScopeInScope, Source: model.SourceProxy, Tags: []string{"modified"},
		Request: &model.Message{Method: "POST", URL: "https://api.example.com/v1/login.json?next=/home",
			Headers: map[string][]string{"Authorization": {"Bearer abc"}}, Body: []byte(`{"user":"alice"}`)},
		Response: &model.Message{StatusCode: 403, Headers: map[string][]string{"Content-Type": {"application/json"}},
			Body: []byte(`{"error":"token expired"}`)},
	}
}

func TestMatchSemantics(t *testing.T) {
	f := flow()
	cases := map[string]bool{
		"":                                    true,
		"host:api.example.com":                true,
		"host:*.example.com":                  true,
		"host:other.com":                      false,
		"method:post":                         true,
		"status:403":                          true,
		"status:4xx":                          true,
		"status:5xx":                          false,
		"status:400-499":                      true,
		"status:>=500":                        false,
		"in:scope":                            true,
		"source:proxy":                        true,
		"source:repeater":                     false,
		"ext:json":                            true,
		"-ext:json":                           false,
		"tag:modified":                        true,
		`body~"token expired"`:                true,
		`req~alice`:                           true,
		`resp~alice`:                          false,
		`header~bearer`:                       true,
		"login":                               true,
		"host:api.example.com -login":         false,
		"method:POST status:4xx body~expired": true,
	}
	for q, want := range cases {
		got := MustParse(q).Match(f)
		if got != want {
			t.Errorf("%q: got %v want %v", q, got, want)
		}
	}
}

func TestParseErrorsAreExplicit(t *testing.T) {
	for _, q := range []string{"colour:red", "status:abc", `body~"unterminated`} {
		if _, err := Parse(q); err == nil {
			t.Errorf("%q should fail to parse", q)
		}
	}
	// A needle shorter than the trigram index can serve is fine in memory
	// but must be refused for SQL rather than silently matching nothing.
	q := MustParse(`body~ab`)
	if _, _, err := q.SQL(); err == nil {
		t.Error("short body search must be an SQL error")
	}
}

// Partial flows (summaries) cannot evaluate full-text terms; they must not
// be hidden by them.
func TestPartialFlowKeepsTextTermsOpen(t *testing.T) {
	f := flow()
	f.Partial = true
	f.Response.Body = nil
	if !MustParse(`body~"not there"`).Match(f) {
		t.Fatal("partial flow hidden by a text term")
	}
	s := model.Summarize(flow())
	if !MustParse("status:4xx body~anything").MatchSummary(&s) || MustParse("status:2xx").MatchSummary(&s) {
		t.Fatal("summary matching")
	}
}

// User input must only ever reach SQL as bound parameters.
func TestSQLBindsEveryValue(t *testing.T) {
	evil := `host:"x' OR 1=1 --" path:"%_" body~"'; DROP TABLE flows; --"`
	where, args, err := MustParse(evil).SQL()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(where, "DROP") || strings.Contains(where, "OR 1=1") {
		t.Fatalf("value leaked into SQL: %s", where)
	}
	if len(args) < 3 {
		t.Fatalf("expected bound args, got %v", args)
	}
	joined := ""
	for _, a := range args {
		if s, ok := a.(string); ok {
			joined += s + "|"
		}
	}
	if !strings.Contains(joined, `\%\_`) {
		t.Fatalf("LIKE wildcards not escaped: %q", joined)
	}
	if w, a, _ := (&Query{}).SQL(); w != "1=1" || len(a) != 0 {
		t.Fatalf("empty query: %q %v", w, a)
	}
}
