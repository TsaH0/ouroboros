package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/TsaH0/ouroboros/internal/mcpserver"
)

// defaultDBPath is the database location shared by the proxy and the MCP server.
func defaultDBPath() (string, error) {
	if p := os.Getenv("OUROBOROS_DB"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("home dir: %w", err)
	}
	return filepath.Join(home, ".config", "ouroboros", "ouroboros.db"), nil
}

const mcpUsage = `Usage: ouroboros mcp [--db PATH] [--allow-credentials] [--verbose]

Serve the captured-traffic database to an LLM agent over the Model Context
Protocol (stdio). Read-only: it never modifies the database or sends traffic.

Register with an MCP client, e.g. Claude Code:
  claude mcp add ouroboros -- ouroboros mcp

Flags:
`

// runMCP serves MCP over stdio. Stdout carries the protocol, so all
// diagnostics go to stderr.
func runMCP(args []string) int {
	fs := flag.NewFlagSet("ouroboros mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, mcpUsage)
		fs.PrintDefaults()
	}
	dbPath := fs.String("db", "", "SQLite database path (default: $OUROBOROS_DB or ~/.config/ouroboros/ouroboros.db)")
	verbose := fs.Bool("verbose", false, "log MCP activity to stderr")
	allowCreds := fs.Bool("allow-credentials", false, "let the agent request unredacted Authorization/Cookie/API-key headers")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	path := *dbPath
	if path == "" {
		p, err := defaultDBPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "ouroboros mcp: %v\n", err)
			return 1
		}
		path = p
	}

	logOut := io.Discard
	if *verbose {
		logOut = os.Stderr
	}
	logger := slog.New(slog.NewTextHandler(logOut, nil))

	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		mcpserver.Version = info.Main.Version
	}

	db := mcpserver.NewDB(path)
	defer db.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := mcpserver.New(db, logger, mcpserver.Options{AllowCredentials: *allowCreds}).Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "ouroboros mcp: %v\n", err)
		return 1
	}
	return 0
}
