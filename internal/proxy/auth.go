package proxy

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
)

// SetProxyAuth makes the proxy require "user:password" from its clients, with
// HTTP Basic authentication. Call it before serving.
func (p *Proxy) SetProxyAuth(credentials string) error {
	user, password, _ := strings.Cut(credentials, ":")
	if user == "" || password == "" {
		return errors.New("proxy credentials must be user:password") // never quote them
	}
	sum := sha256.Sum256([]byte(credentials))
	p.auth = &sum
	return nil
}

// authorized checks a client's credentials and removes them from the request,
// so they are neither recorded nor forwarded.
func (p *Proxy) authorized(r *http.Request) bool {
	if p.auth == nil {
		return true
	}
	// BasicAuth reads the Authorization header only.
	h := http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}
	r.Header.Del("Proxy-Authorization")
	user, password, ok := h.BasicAuth()
	sum := sha256.Sum256([]byte(user + ":" + password))
	return subtle.ConstantTimeCompare(sum[:], p.auth[:]) == 1 && ok
}
