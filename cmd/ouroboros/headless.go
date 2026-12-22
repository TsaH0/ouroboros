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
	"path/filepath"
	"syscall"
	"time"

	"github.com/TsaH0/ouroboros/internal/bus"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/report"
	"github.com/TsaH0/ouroboros/internal/store"
)

const headlessUsage = `Usage: ouroboros headless [flags]

Run the engine without the TUI: the proxy records traffic and the passive
scanner raises findings (printed to stderr as they appear). Point a browser,
test suite or crawler at the proxy; stop with Ctrl+C or --duration.

For CI: --report-out writes a report on exit, without credentials, and
--fail-on makes the exit status 1 when a finding at or above that severity
exists that is not marked as a false positive.

Flags:
`

func runHeadless(args []string) int {
	fs := flag.NewFlagSet("ouroboros headless", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stderr, headlessUsage); fs.PrintDefaults() }
	core := addCoreFlags(fs)
	duration := fs.Duration("duration", 0, "Stop after this long (0 = until interrupted)")
	findingsJSON := fs.String("findings-json", "", "Write all findings as stored, as JSON, to this file on exit")
	var reports reportFlags
	reports.add(fs)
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

	if err := reports.check(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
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
		logger.Printf("[%s] %s — %s %s", f.Severity, report.Line(f.Title), report.Line(f.Host), report.Line(f.Evidence))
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
	if err := reports.write(findings); err != nil {
		fmt.Fprintf(os.Stderr, "error: write report: %v\n", err)
		return 1
	}
	scanned, dropped := eng.Audit.Stats()
	logger.Printf("scanned %d flows (%d skipped: queue full), %d findings", scanned, dropped, len(findings))
	return exitCodeFor(findings, *failOn)
}

// reportFlags are the reports to write on exit.
type reportFlags struct {
	paths   []string
	format  string
	formats []report.Format // of paths, set by check
}

func (r *reportFlags) add(fs *flag.FlagSet) {
	fs.Func("report-out", "Write a report without credentials to this file on exit: .html, .md, .sarif or .json (repeatable)", func(path string) error {
		if path == "" {
			return errors.New("empty file name")
		}
		r.paths = append(r.paths, path)
		return nil
	})
	fs.StringVar(&r.format, "report-format", "", "Format of --report-out if its extension does not tell ("+report.Formats+")")
}

// check finds mistakes before the run rather than after it.
func (r *reportFlags) check() error {
	if r.format != "" && len(r.paths) == 0 {
		return errors.New("--report-format needs --report-out")
	}
	r.formats = nil
	for _, path := range r.paths {
		format, err := report.FormatOf(path)
		if r.format != "" {
			format, err = report.ParseFormat(r.format)
		}
		if err != nil {
			return err
		}
		if st, err := os.Stat(filepath.Dir(path)); err != nil {
			return fmt.Errorf("--report-out: %w", err)
		} else if !st.IsDir() {
			return fmt.Errorf("--report-out: %s is not a directory", filepath.Dir(path))
		}
		r.formats = append(r.formats, format)
	}
	return nil
}

func (r *reportFlags) write(findings []*model.Finding) error {
	rep := report.New(findings, time.Now())
	var errs []error
	for i, path := range r.paths {
		errs = append(errs, rep.WriteFile(path, r.formats[i], true))
	}
	return errors.Join(errs...)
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
