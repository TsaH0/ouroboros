package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
)

// startProxy binds addr and serves h in the background. Binding happens
// synchronously so the caller can report a busy port before starting the TUI.
// Server-side errors (bad handshakes, accept failures) go to errLog, never to
// the terminal.
func startProxy(addr string, h http.Handler, errLog *log.Logger, wrap ...listenerWrapper) (*http.Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("proxy cannot listen on %s: %w", addr, err)
	}
	for _, w := range wrap {
		if w != nil {
			ln = w(ln)
		}
	}
	srv := &http.Server{Addr: ln.Addr().String(), Handler: h, ErrorLog: errLog}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errLog.Printf("proxy stopped: %v", err)
		}
	}()
	return srv, nil
}

// listenerWrapper decorates the proxy listener (invisible proxying).
type listenerWrapper func(net.Listener) net.Listener

// openRuntimeLog opens ~/.config/ouroboros/ouroboros.log (or the directory
// of $OUROBOROS_DB) for messages produced while the TUI owns the terminal.
// If the file cannot be opened, messages are discarded rather than drawn
// over the UI.
func openRuntimeLog() (*log.Logger, func()) {
	discard := log.New(io.Discard, "", 0)
	dbPath, err := defaultDBPath()
	if err != nil {
		return discard, func() {}
	}
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return discard, func() {}
	}
	f, err := os.OpenFile(filepath.Join(dir, "ouroboros.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return discard, func() {}
	}
	return log.New(f, "", log.LstdFlags), func() { f.Close() }
}
