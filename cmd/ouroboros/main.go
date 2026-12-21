package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/recon"
	"github.com/TsaH0/ouroboros/internal/recon/providers/gau"
	"github.com/TsaH0/ouroboros/internal/recon/providers/searchsploit"
	"github.com/TsaH0/ouroboros/internal/recon/providers/subfinder"
	"github.com/TsaH0/ouroboros/internal/recon/providers/wayback"
	"github.com/TsaH0/ouroboros/internal/recon/providers/whatweb"
	"github.com/TsaH0/ouroboros/internal/skill"
	"github.com/TsaH0/ouroboros/internal/tui"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "mcp":
			os.Exit(runMCP(os.Args[2:]))
		case "headless":
			os.Exit(runHeadless(os.Args[2:]))
		}
	}

	installCA := flag.Bool("install-ca", false, "Print the CA certificate for browser installation")
	installSkill := flag.Bool("install-skill", false, "Install Ouroboros Advisor skill to ~/.agents/skills")
	skillDir := flag.String("skill-dir", "", "Skill install directory (default: ~/.agents/skills/ouroboros-advisor)")
	core := addCoreFlags(flag.CommandLine)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: ouroboros [flags]\n       ouroboros headless [flags]   (no TUI; CI findings report)\n       ouroboros mcp [flags]        (MCP server for LLM agents)\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}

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
	os.Exit(runTUI(core))
}

func runTUI(core *coreFlags) int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	st, err := core.openStore()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer st.Close()

	// Start-up warnings print before the TUI takes the terminal.
	eng, err := core.newEngine(ctx, st, log.Printf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer eng.Close()

	reconRunner := recon.DefaultCommandRunner{}
	eng.Recon = recon.NewEngine(recon.NewCache(), reconRunner, []recon.ProviderMetadata{
		{Provider: &subfinder.Provider{Runner: reconRunner}, Role: recon.RoleDiscovery, Timeout: 60},
		{Provider: &gau.Provider{Runner: reconRunner}, Role: recon.RoleDiscovery, Timeout: 60},
		{Provider: &wayback.Provider{Runner: reconRunner}, Role: recon.RoleDiscovery, Timeout: 60},
		{Provider: &whatweb.Provider{Runner: reconRunner}, Role: recon.RoleEnrichment, Timeout: 30},
		{Provider: &searchsploit.Provider{Runner: reconRunner}, Role: recon.RoleEnrichment, Timeout: 30},
	})

	app := tui.NewAppModel(st, eng.Proxy, eng.Scope)
	app.SetEngine(eng)
	p := tea.NewProgram(app, tea.WithContext(ctx))
	stopBridge := tui.Bridge(eng.Bus, p)
	defer stopBridge()

	// LLM analysis is intentionally decoupled from the TUI. Agents connect
	// through `ouroboros mcp` (see mcp.go), which reads the same database.

	// Bind the proxy port before the TUI takes over the terminal, so a busy
	// port is reported on a normal screen and the terminal is never left in
	// raw mode by a fatal log from a background goroutine.
	runtimeLog, closeLog := openRuntimeLog()
	defer closeLog()
	proxyServer, err := startProxy(*core.proxyAddr, eng.Proxy, runtimeLog, core.listenerWrap(eng.Proxy))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	app.SetProxyAddr(proxyServer.Addr)
	fmt.Fprintf(os.Stderr, "proxy listening on %s\n", proxyServer.Addr)
	if w := exposureWarning(proxyServer.Addr); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}

	// From here on the TUI owns the terminal: anything else that logs goes
	// to the runtime log file instead of being drawn over the screen.
	log.SetOutput(runtimeLog.Writer())

	// Run TUI (blocks until quit).
	code := 0
	if _, err := p.Run(); err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "tui error: %v\n", err)
		code = 1
	}

	// Shutdown proxy and unblock any paused intercepted requests.
	eng.Proxy.Close()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = proxyServer.Shutdown(shutdownCtx)
	return code
}
