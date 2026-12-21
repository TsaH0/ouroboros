package sitemap

import (
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
)

func flow(id, method, u string, status int, body, ct string) *model.Flow {
	return &model.Flow{ID: id, ScopeStatus: model.ScopeInScope,
		Request:  &model.Message{Method: method, URL: u, Body: []byte(body), Headers: map[string][]string{"Content-Type": {ct}}},
		Response: &model.Message{StatusCode: status}}
}

func TestTreeBuildsAndFlattens(t *testing.T) {
	tr := New()
	tr.AddFlow(flow("1", "GET", "https://api.x.com/v1/users?id=1", 200, "", ""))
	tr.AddFlow(flow("2", "POST", "https://api.x.com/v1/users", 201, `{"name":"a","role":"b"}`, "application/json"))
	tr.AddFlow(flow("3", "POST", "https://api.x.com/login", 302, "user=a&pass=b", "application/x-www-form-urlencoded"))
	tr.AddDiscovered("https://api.x.com/v1/admin?debug=1")
	tr.AddIssue("https://api.x.com/v1/users")

	rows := tr.Flatten(nil, "")
	if len(rows) != 1 || rows[0].Label != "https://api.x.com" || rows[0].Flows != 3 || rows[0].Issues != 1 {
		t.Fatalf("collapsed: %+v", rows)
	}
	exp := map[string]bool{"https://api.x.com": true, "https://api.x.com/v1": true}
	rows = tr.Flatten(exp, "")
	var labels []string
	for _, r := range rows {
		labels = append(labels, r.Label)
	}
	want := []string{"https://api.x.com", "v1", "admin", "users", "login"}
	if len(labels) != len(want) {
		t.Fatalf("labels %v", labels)
	}
	for i := range want {
		if labels[i] != want[i] {
			t.Fatalf("labels %v", labels)
		}
	}
	users := rows[3]
	if users.Flows != 2 || len(users.Methods) != 2 || users.Issues != 1 {
		t.Fatalf("users %+v", users)
	}
	if got := users.Params; len(got) != 3 || got[0] != "id" || got[1] != "name" || got[2] != "role" {
		t.Fatalf("params %v", got)
	}
	admin := rows[2]
	if admin.Requested || admin.Params[0] != "debug" {
		t.Fatalf("discovered node %+v", admin)
	}
	if login := rows[4]; login.Params[0] != "pass" || login.Statuses[0] != 302 {
		t.Fatalf("login %+v", login)
	}
	if tr.Generation() != 5 {
		t.Fatalf("gen %d", tr.Generation())
	}
	if len(tr.Flatten(nil, "nomatch")) != 0 {
		t.Fatal("filter")
	}
}

func TestBadInputIgnored(t *testing.T) {
	tr := New()
	tr.AddFlow(nil)
	tr.AddFlow(&model.Flow{Request: &model.Message{URL: "::bad"}})
	tr.AddDiscovered("ftp://x/y")
	if len(tr.Flatten(nil, "")) != 0 {
		t.Fatal("should be empty")
	}
}

func TestDefaultPortIsTheSameHost(t *testing.T) {
	tr := New()
	tr.AddFlow(flow("1", "GET", "https://a.test/x", 200, "", ""))
	tr.AddDiscovered("https://a.test:443/y")
	tr.AddDiscovered("https://a.test:8443/z")
	if rows := tr.Flatten(nil, ""); len(rows) != 2 {
		t.Errorf("hosts: %+v", rows)
	}
}
