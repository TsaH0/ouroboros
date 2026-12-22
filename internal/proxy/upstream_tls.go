package proxy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"
)

// ClientCert is a certificate shown to servers that ask for one (mutual TLS).
type ClientCert struct {
	Host     string // name or glob without a port, e.g. "*.example.com"
	CertFile string // PEM
	KeyFile  string // PEM; may be the same file
}

// ParseClientCert reads "host=cert.pem,key.pem", or "host=both.pem" for a file
// that holds the certificate and the key.
func ParseClientCert(s string) (ClientCert, error) {
	host, files, _ := strings.Cut(s, "=")
	cert, key, both := strings.Cut(files, ",")
	c := ClientCert{Host: strings.TrimSpace(host), CertFile: strings.TrimSpace(cert), KeyFile: strings.TrimSpace(key)}
	if !both {
		c.KeyFile = c.CertFile
	}
	if c.Host == "" || c.CertFile == "" || c.KeyFile == "" {
		return ClientCert{}, fmt.Errorf("client certificate %q: want host=cert.pem,key.pem", s)
	}
	return c, nil
}

// loadedCert is a ClientCert read from disk.
type loadedCert struct {
	host string
	cert tls.Certificate
}

func loadClientCerts(certs []ClientCert) ([]*loadedCert, error) {
	var out []*loadedCert
	for _, c := range certs {
		if c.Host == "" {
			return nil, errors.New("client certificate without a host")
		}
		host := strings.ToLower(c.Host)
		if _, err := path.Match(host, "x"); err != nil {
			return nil, fmt.Errorf("client certificate host %q: %w", c.Host, err)
		}
		pair, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("client certificate for %s: %w", c.Host, err)
		}
		out = append(out, &loadedCert{host: host, cert: pair})
	}
	return out, nil
}

// clientCert returns the first certificate configured for host, or nil.
func (o *resolvedOptions) clientCert(host string) *loadedCert {
	host = strings.ToLower(host)
	for _, c := range o.certs {
		if ok, _ := path.Match(c.host, host); ok || c.host == host {
			return c
		}
	}
	return nil
}

// Transport returns base with the proxy's upstream TLS settings applied: the
// client certificate of each request's host and, if chosen, no verification of
// server certificates. Changed settings hold from the next request on.
//
// A tls.Config cannot tell which host asks for a certificate, so every
// certificate gets a copy of base, with connections of its own.
func (p *Proxy) Transport(base *http.Transport) http.RoundTripper {
	return &upstreamTransport{p: p, base: base}
}

type upstreamTransport struct {
	p    *Proxy
	base *http.Transport

	mu       sync.Mutex
	opts     *resolvedOptions // what the variants were made for
	variants map[*loadedCert]*http.Transport
}

func (t *upstreamTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.pick(r).RoundTrip(r)
}

func (t *upstreamTransport) pick(r *http.Request) *http.Transport {
	t.mu.Lock()
	defer t.mu.Unlock()
	if o := t.p.opts.Load(); o != t.opts {
		t.closeVariants()
		t.opts = o
	}
	if r.URL.Scheme != "https" {
		return t.base
	}
	cert := t.opts.clientCert(r.URL.Hostname())
	if cert == nil && !t.opts.InsecureUpstream {
		return t.base
	}
	if tr := t.variants[cert]; tr != nil {
		return tr
	}
	tr := t.base.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.InsecureSkipVerify = t.opts.InsecureUpstream
	if cert != nil {
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert.cert}
	}
	if t.variants == nil {
		t.variants = map[*loadedCert]*http.Transport{}
	}
	t.variants[cert] = tr
	return tr
}

// closeVariants drops the variants. Connections still in use finish their
// request and are not used again.
func (t *upstreamTransport) closeVariants() {
	for _, tr := range t.variants {
		tr.CloseIdleConnections()
	}
	t.variants = nil
}

// CloseIdleConnections is also what http.Client.CloseIdleConnections calls.
func (t *upstreamTransport) CloseIdleConnections() {
	t.base.CloseIdleConnections()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeVariants()
}
