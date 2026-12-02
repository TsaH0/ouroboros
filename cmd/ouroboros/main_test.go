package main

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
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
