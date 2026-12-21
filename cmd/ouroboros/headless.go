package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TsaH0/ouroboros/internal/bus"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/store"
)

const headlessUsage = `Usage: ouroboros headless [flags]

Run the engine without the TUI: the proxy records traffic and the passive
scanner raises findings (printed to stderr as they appear). Point a browser,
test suite or crawler at the proxy; stop with Ctrl+C or --duration.

For CI: --findings-json writes every finding on exit and --fail-on makes
the exit status 1 when an open finding at or above that severity exists.

Flags:
`

func runHeadless(args []string) int {
	fs := flag.NewFlagSet("ouroboros headless", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stderr, headlessUsage); fs.PrintDefaults() }
	core := addCoreFlags(fs)
	duration := fs.Duration("duration", 0, "Stop after this long (0 = until interrupted)")
	findingsJSON := fs.String("findings-json", "", "Write all findings as JSON to this file on exit")
	failOn := fs.String("fail-on", "", "Exit 1 if an open finding of this severity or higher exists (info|low|medium|high|critical)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *failOn != "" && model.Severity(*failOn).Rank() == 0 && *failOn != string(model.SeverityInfo) {
		fmt.Fprintf(os.Stderr, "error: unknown severity %q\n", *failOn)
		return 2
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *duration > 0 {
		var c2 context.CancelFunc
		ctx, c2 = context.WithTimeout(ctx, *duration)
		defer c2()
	}
	logger := log.New(os.Stderr, "", log.LstdFlags)
	st, err := core.openStore()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer st.Close()
	eng, err := core.newEngine(ctx, st, logger.Printf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer eng.Close()

	stopPrint := bus.Handle(eng.Bus, 1024, func(e msg.FindingRaised) {
		f := e.Finding
		logger.Printf("[%s] %s — %s %s", f.Severity, f.Title, f.Host, f.Evidence)
	})
	srv, err := startProxy(*core.proxyAddr, eng.Proxy, logger, core.listenerWrap(eng.Proxy))
	if err != nil {
		stopPrint()
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	logger.Printf("headless engine: proxy on %s (Ctrl+C to stop)", srv.Addr)
	if w := exposureWarning(srv.Addr); w != "" {
		logger.Print(w)
	}
	<-ctx.Done()
	shutdownCtx, sc := context.WithTimeout(context.Background(), 5*time.Second)
	defer sc()
	_ = srv.Shutdown(shutdownCtx)
	// Let queued flows finish their passive scan before reporting.
	eng.Close()
	stopPrint()

	findings, err := st.ListFindings(context.Background(), store.FindingFilter{Limit: 100000})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: list findings: %v\n", err)
		return 1
	}
	if *findingsJSON != "" {
		if findings == nil {
			findings = []*model.Finding{} // "[]", not "null", for CI parsers
		}
		b, err := json.MarshalIndent(findings, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: encode findings: %v\n", err)
			return 1
		}
		if err := os.WriteFile(*findingsJSON, b, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	}
	scanned, dropped := eng.Audit.Stats()
	logger.Printf("scanned %d flows (%d skipped: queue full), %d findings", scanned, dropped, len(findings))
	return exitCodeFor(findings, *failOn)
}

// exitCodeFor is 1 when an open finding reaches the threshold.
func exitCodeFor(findings []*model.Finding, failOn string) int {
	if failOn == "" {
		return 0
	}
	threshold := model.Severity(failOn).Rank()
	for _, f := range findings {
		if f.Status != model.FindingFalsePositive && f.Severity.Rank() >= threshold {
			return 1
		}
	}
	return 0
}
