package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/TsaH0/ouroboros/internal/engine"
	"github.com/TsaH0/ouroboros/internal/ext"
	"github.com/TsaH0/ouroboros/internal/proxy"
	"github.com/TsaH0/ouroboros/internal/store"
)

// defaultProxyAddr accepts local clients only: an intercepting proxy open to
// the network would relay, and record, anyone's traffic.
const defaultProxyAddr = "127.0.0.1:8080"

// coreFlags are shared by the TUI and the headless runner.
type coreFlags struct {
	proxyAddr   *string
	dbPath      *string
	memory      *bool
	noHTTP2     *bool
	upstream    *string
	passThrough *string
	invisible   *bool
	invisPort   *string
	extDir      *string
	noExt       *bool
}

func addCoreFlags(fs *flag.FlagSet) *coreFlags {
	return &coreFlags{
		proxyAddr:   fs.String("proxy-addr", defaultProxyAddr, "Proxy listen address (use :8080 to accept other devices on your network)"),
		dbPath:      fs.String("db", "", "SQLite database path (default: ~/.config/ouroboros/ouroboros.db)"),
		memory:      fs.Bool("memory", false, "Use in-memory store instead of SQLite"),
		noHTTP2:     fs.Bool("no-http2", false, "Do not offer HTTP/2 to intercepted clients"),
		upstream:    fs.String("upstream-proxy", "", "Chain upstream traffic through http://, https:// or socks5:// proxy"),
		passThrough: fs.String("pass-through", "", "Comma-separated host globs to tunnel without TLS interception"),
		invisible:   fs.Bool("invisible", false, "Also accept non-proxy-aware clients (invisible proxying)"),
		invisPort:   fs.String("invisible-port", "443", "Upstream port for TLS clients of --invisible"),
		extDir:      fs.String("extensions", "", "Starlark extensions directory (default: ~/.config/ouroboros/extensions)"),
		noExt:       fs.Bool("no-extensions", false, "Do not load extensions"),
	}
}

// openStore opens the configured store; the caller closes it.
func (c *coreFlags) openStore() (store.Store, error) {
	if *c.memory {
		return store.NewMemoryStore(), nil
	}
	path := *c.dbPath
	if path == "" {
		p, err := defaultDBPath()
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, fmt.Errorf("create config dir: %w", err)
		}
		path = p
	}
	s, err := store.NewSQLiteStore(path)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	return s, nil
}

// newEngine builds the engine and applies command-line overrides on top of
// the persisted proxy options (overrides are not persisted).
func (c *coreFlags) newEngine(ctx context.Context, st store.Store, logf func(string, ...any)) (*engine.Engine, error) {
	dir := *c.extDir
	if dir == "" && !*c.noExt {
		dir, _ = ext.DefaultDir()
	}
	if *c.noExt {
		dir = ""
	}
	e, err := engine.New(ctx, st, engine.Config{ExtensionsDir: dir, LoadCA: true, Logf: logf})
	if err != nil {
		return nil, err
	}
	if err := e.Proxy.SetInvisiblePort(*c.invisPort); err != nil {
		e.Close()
		return nil, err
	}
	o := e.Proxy.Options()
	changed := false
	if *c.noHTTP2 {
		o.EnableHTTP2, changed = false, true
	}
	if *c.upstream != "" {
		o.UpstreamProxy, changed = *c.upstream, true
	}
	if *c.passThrough != "" {
		for _, p := range strings.Split(*c.passThrough, ",") {
			if p = strings.TrimSpace(p); p != "" {
				o.PassThrough = append(o.PassThrough, p)
			}
		}
		changed = true
	}
	if changed {
		if err := e.Proxy.SetOptions(o); err != nil {
			e.Close()
			return nil, err
		}
	}
	return e, nil
}

// listenerWrap returns the invisible-proxy wrapper when enabled.
func (c *coreFlags) listenerWrap(p *proxy.Proxy) listenerWrapper {
	if !*c.invisible {
		return nil
	}
	return p.WrapListener
}
