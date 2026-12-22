package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/store"
)

// The proxy used to bind inside a goroutine after the TUI had taken over the
// terminal: a busy port called log.Fatalf on the alternate screen and exited
// without restoring the terminal. Binding first reports the error up front.
func TestStartProxyReportsBusyPortBeforeTheUIStarts(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()

	srv, err := startProxy(busy.Addr().String(), http.NotFoundHandler(), log.New(&bytes.Buffer{}, "", 0))
	if err == nil {
		srv.Close()
		t.Fatal("startProxy on a busy port must return an error")
	}
	if !strings.Contains(err.Error(), busy.Addr().String()) {
		t.Fatalf("error should name the address: %v", err)
	}
}

// http.Server logs connection errors with the standard logger by default,
// which writes over the TUI. They must go to the logger we pass instead.
func TestStartProxyServesAndLogsToTheGivenLogger(t *testing.T) {
	var logs bytes.Buffer
	srv, err := startProxy("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}), log.New(&logs, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())

	if srv.ReadHeaderTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Error("a client that stops sending must not hold its connection forever")
	}
	if srv.ErrorLog == nil {
		t.Fatal("server ErrorLog must be set so net/http never writes to the terminal")
	}
	resp, err := http.Get("http://" + srv.Addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot {
		t.Fatalf("status = %d, want 418", resp.StatusCode)
	}
}

// The proxy used to listen on every interface by default, which let anyone on
// the same network relay traffic through it.
func TestDefaultProxyAddressIsLocalOnly(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	core := addCoreFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if w := exposureWarning(*core.proxyAddr); w != "" {
		t.Fatalf("default address %s is reachable from the network", *core.proxyAddr)
	}
	for addr, exposed := range map[string]bool{
		"127.0.0.1:8080": false, "[::1]:8080": false, "localhost:8080": false,
		":8080": true, "0.0.0.0:8080": true, "[::]:8080": true, "192.168.1.5:8080": true,
	} {
		if got := exposureWarning(addr) != ""; got != exposed {
			t.Errorf("exposureWarning(%q) warned = %v, want %v", addr, got, exposed)
		}
	}
}

func TestUpstreamAndAuthFlags(t *testing.T) {
	t.Setenv(proxyAuthEnv, "")
	parse := func(args ...string) *coreFlags {
		t.Helper()
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		core := addCoreFlags(fs)
		if err := fs.Parse(append(args, "--memory", "--no-extensions")); err != nil {
			t.Fatal(err)
		}
		return core
	}
	build := func(core *coreFlags) (*engine.Engine, error) {
		t.Helper()
		t.Setenv("HOME", t.TempDir())
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		e, err := core.newEngine(context.Background(), store.NewMemoryStore(), t.Logf)
		if err == nil {
			t.Cleanup(e.Close)
		}
		return e, err
	}
	status := func(e *engine.Engine) int {
		rec := httptest.NewRecorder()
		e.Proxy.ServeHTTP(rec, httptest.NewRequest("GET", "http://127.0.0.1:1/", nil))
		return rec.Code
	}

	core := parse("--insecure-upstream", "--proxy-auth", "me:secret")
	e, err := build(core)
	if err != nil {
		t.Fatal(err)
	}
	if !e.Proxy.Options().InsecureUpstream || status(e) != http.StatusProxyAuthRequired {
		t.Errorf("insecure %v, status %d", e.Proxy.Options().InsecureUpstream, status(e))
	}
	if w := strings.Join(core.warnings(":8080"), "\n"); !strings.Contains(w, "certificate") || strings.Contains(w, "--proxy-auth") {
		t.Errorf("warnings: %s", w)
	}
	if w := strings.Join(parse().warnings(":8080"), "\n"); !strings.Contains(w, "--proxy-auth") {
		t.Errorf("warnings without a password: %s", w)
	}

	t.Setenv(proxyAuthEnv, "me:secret")
	if e, err = build(parse()); err != nil || status(e) != http.StatusProxyAuthRequired {
		t.Errorf("credentials from the environment: %v", err)
	}
	t.Setenv(proxyAuthEnv, "")

	for _, args := range [][]string{
		{"--client-cert", "a.test=/nonexistent.pem"},
		{"--proxy-auth", "nopassword"},
		{"--proxy-auth", "a:b", "--invisible"},
	} {
		if _, err := build(parse(args...)); err == nil {
			t.Errorf("%v accepted", args)
		} else if strings.Contains(err.Error(), "nopassword") {
			t.Errorf("the error shows the credentials: %v", err)
		}
	}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	addCoreFlags(fs)
	if fs.Parse([]string{"--client-cert", "nohost"}) == nil {
		t.Error("a malformed --client-cert was accepted")
	}
}
