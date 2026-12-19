package ext

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/proxy"
)

const sample = `
NAME = "sample"

def on_request(req):
    req["headers"]["X-Ext"] = ["1"]
    if "/admin" in req["url"]:
        log("saw admin url")
    req["body"] = req["body"].replace("user", "admin")

def on_response(req, resp):
    resp["headers"]["X-Seen-Method"] = [req["method"]]
    return {"status": resp["status"], "headers": resp["headers"], "body": resp["body"] + "!"}

def passive_check(flow):
    r = flow["response"]
    if r and "debug=true" in r["body"]:
        return [{"title": "Debug flag in response", "severity": "low", "evidence": "debug=true"}]
    return []

def hash_url(flow):
    return sha256(flow["request"]["url"])

ACTIONS = {"SHA-256 of URL": hash_url}
`

func load(t *testing.T, src string) *Host {
	t.Helper()
	h := NewHost()
	if err := h.Load("t.star", []byte(src)); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHooksChecksAndActions(t *testing.T) {
	h := load(t, sample)
	u, _ := url.Parse("https://a/admin")
	r := &proxy.Request{Method: "POST", URL: u, Header: http.Header{}, Body: []byte("role=user\x00\xff")}
	if err := h.RequestHook().OnRequest(context.Background(), nil, r); err != nil {
		t.Fatal(err)
	}
	if r.Header.Get("X-Ext") != "1" || string(r.Body) != "role=admin\x00\xff" {
		t.Fatalf("%v %q", r.Header, r.Body)
	}
	if logs := h.Logs(); len(logs) != 1 || !strings.Contains(logs[0], "sample: saw admin url") {
		t.Fatalf("logs %v", logs)
	}
	resp := &proxy.Response{StatusCode: 200, Header: http.Header{}, Body: []byte("ok")}
	if err := h.ResponseHook().OnResponse(context.Background(), &proxy.FlowContext{Request: r}, resp); err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "ok!" || resp.Header.Get("X-Seen-Method") != "POST" {
		t.Fatalf("%q %v", resp.Body, resp.Header)
	}
	f := &model.Flow{ID: "1", Request: &model.Message{Method: "GET", URL: "https://a/x"}, Response: &model.Message{StatusCode: 200, Body: []byte("debug=true")}}
	fs := h.Check().Run(f)
	if len(fs) != 1 || fs[0].Severity != model.SeverityLow || fs[0].Source != "extension" {
		t.Fatalf("%+v", fs)
	}
	e := h.Extensions()[0]
	if e.Name != "sample" || len(e.Actions()) != 1 {
		t.Fatalf("%s %v", e.Name, e.Actions())
	}
	out, err := e.RunAction("SHA-256 of URL", f)
	if err != nil || len(out) != 64 {
		t.Fatalf("%q %v", out, err)
	}
}

func TestRunawayScriptIsStopped(t *testing.T) {
	h := load(t, "def on_request(req):\n    while True:\n        pass\n")
	u, _ := url.Parse("https://a/")
	start := time.Now()
	err := h.RequestHook().OnRequest(context.Background(), nil, &proxy.Request{URL: u, Header: http.Header{}})
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
}

func TestBadScriptsReportErrors(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "good.star"), []byte(`NAME="g"`), 0o600)
	os.WriteFile(filepath.Join(dir, "bad.star"), []byte(`def (`), 0o600)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte(`ignored`), 0o600)
	h := NewHost()
	errs := h.LoadDir(dir)
	if len(errs) != 1 || len(h.Extensions()) != 1 {
		t.Fatalf("errs %v exts %d", errs, len(h.Extensions()))
	}
	if errs := NewHost().LoadDir(filepath.Join(dir, "missing")); errs != nil {
		t.Fatal("missing dir should be fine")
	}
	h2 := load(t, `def on_request(req):
    req["url"] = "not a url"
`)
	u, _ := url.Parse("https://a/")
	r := &proxy.Request{URL: u, Header: http.Header{}}
	if err := h2.RequestHook().OnRequest(context.Background(), nil, r); err == nil {
		t.Fatal("bad url should be reported")
	}
}
