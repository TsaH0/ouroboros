package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/intercept"
	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/recon/providers/gau"
	"github.com/TsaH0/ouroboros/internal/recon/providers/searchsploit"
	"github.com/TsaH0/ouroboros/internal/recon/providers/subfinder"
	"github.com/TsaH0/ouroboros/internal/recon/providers/wayback"
	"github.com/TsaH0/ouroboros/internal/recon/providers/whatweb"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/skill"
	"github.com/TsaH0/ouroboros/internal/store"
	"github.com/TsaH0/ouroboros/internal/tui"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mcp" {
		os.Exit(runMCP(os.Args[2:]))
	}

	installCA := flag.Bool("install-ca", false, "Print the CA certificate for browser installation")
	installSkill := flag.Bool("install-skill", false, "Install Ouroboros Advisor skill to ~/.agents/skills")
	skillDir := flag.String("skill-dir", "", "Skill install directory (default: ~/.agents/skills/ouroboros-advisor)")
	proxyAddr := flag.String("proxy-addr", ":8080", "Proxy listen address")
	dbPath := flag.String("db", "", "SQLite database path (default: ~/.config/ouroboros/ouroboros.db)")
	memory := flag.Bool("memory", false, "Use in-memory store instead of SQLite")
	flag.Parse()

	if *installCA {
		if err := proxy.PrintCACert(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *installSkill {
		if err := skill.Install(*skillDir); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Initialize store.
	var st store.Store
	if *memory {
		st = store.NewMemoryStore()
	} else {
		path := *dbPath
		if path == "" {
			p, err := defaultDBPath()
			if err != nil {
				log.Fatalf("%v", err)
			}
			if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
				log.Fatalf("create config dir: %v", err)
			}
			path = p
		}
		sqlStore, err := store.NewSQLiteStore(path)
		if err != nil {
			log.Fatalf("open database: %v", err)
		}
		st = sqlStore
	}
	defer st.Close()

	// Initialize scope manager.
	scopeMgr := scope.NewManager(st)
	if err := scopeMgr.Load(ctx); err != nil {
		log.Printf("warning: load scope rules: %v", err)
	}
	// Default wildcard scope: ensure '*' (all hosts) is in scope by default
	// so all websites are in scope unless explicitly excluded.
	if len(scopeMgr.Rules()) == 0 {
		_, _ = scopeMgr.AddRule(ctx, scope.Rule{
			Kind:      scope.RuleKindHost,
			Pattern:   "*",
			MatchMode: scope.MatchModeWildcard,
			Action:    scope.ActionInclude,
			Enabled:   true,
			Priority:  0,
			Note:      "Default wildcard scope (* all hosts)",
		})
	}

	// Initialize intercept service (intercept nothing by default).
	is := intercept.NewMatcher(nil)

	// Initialize proxy.
	pxy := proxy.New(st, nil, scopeMgr, is)

	// Load or generate CA for MITM.
	ca, err := proxy.LoadOrGenerateCA()
	if err != nil {
		log.Printf("warning: could not load CA, MITM disabled: %v", err)
	} else {
		pxy.SetCA(ca)
	}

	// Initialize TUI with store, proxy, and scope manager.
	app := tui.NewAppModel(st, pxy, scopeMgr)
	p := tea.NewProgram(app, tea.WithContext(ctx))

	// Wire the program into the proxy so it can send events.
	pxy.SetProgram(p)

	// Initialize recon engine.
	reconCache := recon.NewCache()
	reconRunner := recon.DefaultCommandRunner{}
	reconProviders := []recon.ProviderMetadata{
		{Provider: &subfinder.Provider{Runner: reconRunner}, Role: recon.RoleDiscovery, Timeout: 60},
		{Provider: &gau.Provider{Runner: reconRunner}, Role: recon.RoleDiscovery, Timeout: 60},
		{Provider: &wayback.Provider{Runner: reconRunner}, Role: recon.RoleDiscovery, Timeout: 60},
		{Provider: &whatweb.Provider{Runner: reconRunner}, Role: recon.RoleEnrichment, Timeout: 30},
		{Provider: &searchsploit.Provider{Runner: reconRunner}, Role: recon.RoleEnrichment, Timeout: 30},
	}
	reconEngine := recon.NewEngine(reconCache, reconRunner, reconProviders)
	app.SetReconEngine(reconEngine)

	// LLM analysis is intentionally decoupled from the TUI. Agents connect
	// through `ouroboros mcp` (see mcp.go), which reads the same database.

	// Bind the proxy port before the TUI takes over the terminal, so a busy
	// port is reported on a normal screen and the terminal is never left in
	// raw mode by a fatal log from a background goroutine.
	runtimeLog, closeLog := openRuntimeLog()
	defer closeLog()
	proxyServer, err := startProxy(*proxyAddr, pxy, runtimeLog)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	app.SetProxyAddr(proxyServer.Addr)
	fmt.Fprintf(os.Stderr, "proxy listening on %s\n", proxyServer.Addr)

	// From here on the TUI owns the terminal: anything else that logs goes
	// to the runtime log file instead of being drawn over the screen.
	log.SetOutput(runtimeLog.Writer())

	// Run TUI (blocks until quit).
	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "tui error: %v\n", err)
	}

	// Shutdown proxy and unblock any paused intercepted requests.
	pxy.Close()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = proxyServer.Shutdown(shutdownCtx)
}
