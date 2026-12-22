package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/store"
)

// writeClientCert writes a self-signed client certificate and its key.
func writeClientCert(t *testing.T, name string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for f, b := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: der}, keyFile: {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(f, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile
}

// clientNameServer answers with the protocol and the name in the client
// certificate, if one was sent.
func clientNameServer(t *testing.T, h2 bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := "none"
		if len(r.TLS.PeerCertificates) > 0 {
			name = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		io.WriteString(w, r.Proto+" "+name)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.EnableHTTP2 = h2
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestUpstreamCertificatesAreVerifiedUnlessTurnedOff(t *testing.T) {
	upstream := clientNameServer(t, true)
	pxy := New(store.NewMemoryStore(), nil, nil, nil)
	defer pxy.Close()
	get := func(rt http.RoundTripper) (string, error) {
		resp, err := (&http.Client{Transport: rt}).Get(upstream.URL)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	if _, err := get(pxy.transport); err == nil {
		t.Fatal("an untrusted server certificate was accepted")
	}
	o := pxy.Options()
	o.InsecureUpstream = true
	if err := pxy.SetOptions(o); err != nil {
		t.Fatal(err)
	}
	for want, rt := range map[string]http.RoundTripper{"HTTP/1.1 none": pxy.transport, "HTTP/2.0 none": pxy.transportH2} {
		if got, err := get(rt); err != nil || got != want {
			t.Errorf("insecure: got %q, %v, want %q", got, err, want)
		}
	}
	// Turning it off must not leave a verified-less connection in a pool.
	o.InsecureUpstream = false
	if err := pxy.SetOptions(o); err != nil {
		t.Fatal(err)
	}
	if _, err := get(pxy.transportH2); err == nil {
		t.Error("the certificate is still not verified after turning the option off")
	}
}

func TestClientCertificateIsSentOnlyToItsHost(t *testing.T) {
	upstream := clientNameServer(t, true)
	cert, key := writeClientCert(t, "alice")
	pxy := New(store.NewMemoryStore(), nil, nil, nil)
	defer pxy.Close()
	o := pxy.Options()
	o.InsecureUpstream = true
	o.ClientCerts = []ClientCert{{Host: "127.0.0.*", CertFile: cert, KeyFile: key}}
	if err := pxy.SetOptions(o); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(upstream.URL)
	for host, want := range map[string]string{"127.0.0.1": "HTTP/2.0 alice", "localhost": "HTTP/2.0 none"} {
		resp, err := (&http.Client{Transport: pxy.transportH2}).Get("https://" + host + ":" + u.Port())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != want {
			t.Errorf("%s saw %q, want %q", host, b, want)
		}
	}
}

func TestClientCertificateThroughAnUpstreamProxy(t *testing.T) {
	upstream := clientNameServer(t, false)
	cert, key := writeClientCert(t, "alice")
	chained := httptest.NewServer(New(store.NewMemoryStore(), nil, nil, nil)) // tunnels CONNECT
	defer chained.Close()
	pxy := New(store.NewMemoryStore(), nil, nil, nil)
	defer pxy.Close()
	if err := pxy.SetOptions(Options{UpstreamProxy: chained.URL, InsecureUpstream: true,
		ClientCerts: []ClientCert{{Host: "127.0.0.1", CertFile: cert, KeyFile: key}}}); err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: pxy.transport}).Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "HTTP/1.1 alice" {
		t.Errorf("got %q", b)
	}
}

func TestBadClientCertificatesAreRefused(t *testing.T) {
	cert, key := writeClientCert(t, "a")
	_, otherKey := writeClientCert(t, "b")
	pxy := New(store.NewMemoryStore(), nil, nil, nil)
	defer pxy.Close()
	for name, c := range map[string]ClientCert{
		"no host": {CertFile: cert, KeyFile: key}, "missing file": {Host: "a.test", CertFile: "/nonexistent"},
		"wrong key": {Host: "a.test", CertFile: cert, KeyFile: otherKey}, "bad pattern": {Host: "[", CertFile: cert, KeyFile: key},
	} {
		if err := pxy.SetOptions(Options{ClientCerts: []ClientCert{c}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(pxy.Options().ClientCerts) != 0 {
		t.Error("a refused certificate was installed")
	}
}

func TestParseClientCert(t *testing.T) {
	for in, want := range map[string]ClientCert{
		"api.test=/a/c.pem,/a/k.pem": {"api.test", "/a/c.pem", "/a/k.pem"},
		" *.test = both.pem ":        {"*.test", "both.pem", "both.pem"},
	} {
		if got, err := ParseClientCert(in); err != nil || got != want {
			t.Errorf("%q: %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "c.pem", "=c.pem", "a.test="} {
		if _, err := ParseClientCert(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestProxyAuthentication(t *testing.T) {
	var forwarded http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forwarded = r.Header.Clone() }))
	defer upstream.Close()
	secure := clientNameServer(t, false)
	st := store.NewMemoryStore()
	pxy := New(st, nil, nil, nil)
	defer pxy.Close()
	if err := pxy.SetProxyAuth("me:pa:ss"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(pxy)
	defer srv.Close()
	get := func(user *url.Userinfo, target string) (*http.Response, error) {
		pu, _ := url.Parse(srv.URL)
		pu.User = user
		return (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}).Get(target)
	}
	for _, user := range []*url.Userinfo{nil, url.UserPassword("me", "wrong"), url.UserPassword("x", "pa:ss")} {
		resp, err := get(user, upstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired || !strings.HasPrefix(resp.Header.Get("Proxy-Authenticate"), "Basic") {
			t.Errorf("%v: status %d, %q", user, resp.StatusCode, resp.Header.Get("Proxy-Authenticate"))
		}
		if _, err := get(user, secure.URL); err == nil {
			t.Errorf("%v: CONNECT was allowed", user)
		}
	}
	if flows, _ := st.ListFlows(t.Context()); len(flows) != 0 || forwarded != nil {
		t.Fatalf("refused requests were recorded or forwarded: %d flows, %v", len(flows), forwarded)
	}
	good := url.UserPassword("me", "pa:ss")
	for _, target := range []string{upstream.URL, secure.URL} {
		resp, err := get(good, target)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("%s: status %d with the right password", target, resp.StatusCode)
		}
	}
	flows, _ := st.ListFlows(t.Context())
	for _, f := range flows {
		if f.Request != nil && http.Header(f.Request.Headers).Get("Proxy-Authorization") != "" {
			t.Error("the proxy password was recorded")
		}
	}
	for _, bad := range []string{"me", ":x", "me:"} {
		if pxy.SetProxyAuth(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
