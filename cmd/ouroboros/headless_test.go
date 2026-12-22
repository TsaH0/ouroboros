package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
)

func TestExitCodeFor(t *testing.T) {
	fs := []*model.Finding{
		{Severity: model.SeverityLow, Status: model.FindingOpen},
		{Severity: model.SeverityHigh, Status: model.FindingFalsePositive},
	}
	cases := map[string]int{"": 0, "info": 1, "low": 1, "medium": 0, "high": 0}
	for sev, want := range cases {
		if got := exitCodeFor(fs, sev); got != want {
			t.Errorf("fail-on %q = %d, want %d", sev, got, want)
		}
	}
}

func TestHeadlessRejectsBadSeverity(t *testing.T) {
	if code := runHeadless([]string{"--fail-on", "urgent", "--memory"}); code != 2 {
		t.Fatalf("code %d", code)
	}
}

func TestReportFlagsAreCheckedBeforeTheRun(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--report-out", dir + "/report"},
		{"--report-out", dir + "/missing/r.html"},
		{"--report-out", dir + "/r.x", "--report-format", "pdf"},
		{"--report-format", "html"},
	} {
		if code := runHeadless(append(args, "--memory")); code != 2 {
			t.Errorf("%v: code %d", args, code)
		}
	}
}

func TestHeadlessWritesReports(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Add("Set-Cookie", "session=topsecret")
		fmt.Fprint(w, "<h1>hi</h1>")
	}))
	defer target.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	sarif := filepath.Join(home, "r.sarif")
	code := make(chan int, 1)
	go func() {
		code <- runHeadless([]string{"--memory", "--no-extensions", "--proxy-addr", addr, "--duration", "2s", "--fail-on", "low",
			"--report-out", sarif})
	}()
	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return proxyURL, nil }, DisableKeepAlives: true}}
	for i := 0; ; i++ {
		resp, err := client.Get(target.URL + "/?token=topsecret")
		if err == nil {
			resp.Body.Close()
			break
		}
		if i == 30 {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := <-code; got != 1 {
		t.Errorf("exit status %d, want 1 for --fail-on low", got)
	}
	b, err := os.ReadFile(sarif)
	if err != nil {
		t.Fatal(err)
	}
	if out := string(b); !strings.Contains(out, "cookie-flags/low") || strings.Contains(out, "topsecret") {
		t.Errorf("report:\n%s", out)
	}
}
