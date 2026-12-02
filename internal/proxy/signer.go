package proxy

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// maxCertCacheEntries bounds leaf certificate caching so long-running proxy
	// sessions browsing thousands of domains do not grow memory unboundedly.
	maxCertCacheEntries = 512

	// certRenewMargin ensures cached leaf certificates are rotated before expiry.
	certRenewMargin = 24 * time.Hour
)

type certCacheEntry struct {
	key  string
	cert *tls.Certificate
}

// certLRU is a bounded, concurrency-safe LRU cache for generated leaf certs.
type certLRU struct {
	mu      sync.Mutex
	maxSize int
	ll      *list.List
	items   map[string]*list.Element
}

func newCertLRU(maxSize int) *certLRU {
	return &certLRU{
		maxSize: maxSize,
		ll:      list.New(),
		items:   make(map[string]*list.Element, maxSize),
	}
}

func (c *certLRU) get(key string) (*tls.Certificate, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	entry := el.Value.(*certCacheEntry)
	if entry.cert != nil && entry.cert.Leaf != nil && time.Until(entry.cert.Leaf.NotAfter) < certRenewMargin {
		c.ll.Remove(el)
		delete(c.items, key)
		return nil, false
	}
	c.ll.MoveToFront(el)
	return entry.cert, true
}

func (c *certLRU) put(key string, cert *tls.Certificate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		el.Value.(*certCacheEntry).cert = cert
		c.ll.MoveToFront(el)
		return
	}
	el := c.ll.PushFront(&certCacheEntry{key: key, cert: cert})
	c.items[key] = el
	for c.ll.Len() > c.maxSize {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		c.ll.Remove(oldest)
		delete(c.items, oldest.Value.(*certCacheEntry).key)
	}
}

func (c *certLRU) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

func (c *certLRU) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	c.items = make(map[string]*list.Element, c.maxSize)
}

var certCache = newCertLRU(maxCertCacheEntries)

func caFingerprint(ca *CACert) string {
	if ca == nil || ca.X509 == nil {
		return ""
	}
	sum := sha256.Sum256(ca.X509.Raw)
	return hex.EncodeToString(sum[:8])
}

// SignHost generates a TLS certificate for the given hostname signed by the CA.
func SignHost(ca *CACert, hostname string) (*tls.Certificate, error) {
	if ca == nil {
		return nil, fmt.Errorf("CA not loaded — run --install-ca and install ca.pem in browser/OS")
	}
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if host, _, err := net.SplitHostPort(hostname); err == nil {
		hostname = host
	}
	if hostname == "" {
		return nil, fmt.Errorf("empty hostname for cert generation")
	}

	// Key by CA fingerprint + hostname so rotating or swapping the CA never
	// serves a stale leaf certificate signed by an earlier authority.
	cacheKey := caFingerprint(ca) + "|" + hostname
	if cached, ok := certCache.get(cacheKey); ok {
		return cached, nil
	}

	// Generate leaf key.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}

	// Serial number.
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Ouroboros MITM"},
		},
		DNSNames:    []string{hostname},
		NotBefore:   now.Add(-24 * time.Hour),
		NotAfter:    now.Add(365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	// Handle IP addresses.
	if ip := net.ParseIP(hostname); ip != nil {
		template.IPAddresses = []net.IP{ip}
		template.DNSNames = nil
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, ca.X509, &leafKey.PublicKey, ca.Cert.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("sign certificate: %w", err)
	}

	leafCert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, fmt.Errorf("parse leaf cert: %w", err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{derBytes, ca.Cert.Certificate[0]},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}

	certCache.put(cacheKey, tlsCert)
	return tlsCert, nil
}
