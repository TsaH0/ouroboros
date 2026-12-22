package main

import (
	"context"
	"errors"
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
	insecure    *bool
	proxyAuth   *string
	clientCerts []proxy.ClientCert
}

// proxyAuthEnv holds the --proxy-auth value without showing it in the process
// list.
const proxyAuthEnv = "OUROBOROS_PROXY_AUTH"

func addCoreFlags(fs *flag.FlagSet) *coreFlags {
	c := &coreFlags{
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
		insecure:    fs.Bool("insecure-upstream", false, "Accept any server certificate, for this run (self-signed test servers)"),
		proxyAuth:   fs.String("proxy-auth", "", "Require user:password from proxy clients (or set $"+proxyAuthEnv+", which other local users cannot see)"),
	}
	fs.Func("client-cert", "Client certificate for a host, as host=cert.pem,key.pem (host may be a glob; repeatable)", func(s string) error {
		cert, err := proxy.ParseClientCert(s)
		if err != nil {
			return err
		}
		c.clientCerts = append(c.clientCerts, cert)
		return nil
	})
	return c
}

// credentials returns what proxy clients must send, or "".
func (c *coreFlags) credentials() string {
	if *c.proxyAuth != "" {
		return *c.proxyAuth
	}
	return os.Getenv(proxyAuthEnv)
}

// warnings lists what is risky about running with these flags on addr.
func (c *coreFlags) warnings(addr string) []string {
	var out []string
	if w := exposureWarning(addr); w != "" {
		if c.credentials() == "" {
			w += "; use --proxy-auth to require a password"
		}
		out = append(out, w)
	}
	if *c.insecure {
		out = append(out, "warning: server certificates are not verified (--insecure-upstream)")
	}
	return out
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
	if auth := c.credentials(); auth != "" {
		err := e.Proxy.SetProxyAuth(auth)
		if *c.invisible {
			err = errors.New("--proxy-auth cannot be combined with --invisible, whose clients do not know they use a proxy")
		}
		if err != nil {
			e.Close()
			return nil, err
		}
	}
	o := e.Proxy.Options()
	changed := false
	if *c.insecure || len(c.clientCerts) > 0 {
		o.InsecureUpstream, o.ClientCerts, changed = *c.insecure, c.clientCerts, true
	}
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
