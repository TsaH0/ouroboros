package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

// WrapListener adds invisible proxying to the proxy's listener. Clients that
// are not proxy-aware (traffic redirected to the proxy port by DNS, hosts
// file or firewall rules) are handled too:
//
//   - a plain HTTP request in origin form is routed by its Host header
//     (ServeHTTP already does this);
//   - a connection that starts with a TLS handshake is MITM'd directly,
//     using the ClientHello's SNI as the upstream host on the port set with
//     SetInvisiblePort. Hosts that are out of scope or on the pass-through
//     list are tunnelled unread, as they are for CONNECT.
//
// Other connections are handed to the HTTP server unchanged.
func (p *Proxy) WrapListener(l net.Listener) net.Listener {
	il := &invisibleListener{Listener: l, p: p, conns: make(chan net.Conn), done: make(chan struct{})}
	go il.loop()
	return il
}

type invisibleListener struct {
	net.Listener
	p         *Proxy
	conns     chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
	errMu     sync.Mutex
	err       error
}

func (l *invisibleListener) loop() {
	for {
		c, err := l.Listener.Accept()
		if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ECONNABORTED) {
			// Out of descriptors, or a client that gave up: both pass.
			l.p.logf("proxy: accept: %v; retrying", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if err != nil {
			l.errMu.Lock()
			l.err = err
			l.errMu.Unlock()
			l.Close()
			return
		}
		go l.classify(c)
	}
}

func (l *invisibleListener) classify(c net.Conn) {
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	first, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		c.Close()
		return
	}
	conn := &readBufferedConn{Conn: c, br: br}
	if first[0] == 0x16 && l.p.ca != nil { // TLS handshake record
		if l.p.isOwn(c.RemoteAddr().String()) {
			c.Close()
			return
		}
		l.p.serveInvisibleTLS(conn, c.RemoteAddr().String())
		return
	}
	select {
	case l.conns <- conn:
	case <-l.done:
		c.Close()
	}
}

// serveInvisibleTLS serves a client that started a TLS handshake without a
// CONNECT request.
func (p *Proxy) serveInvisibleTLS(client net.Conn, clientAddr string) {
	ctx := context.Background()
	sni, conn := peekSNI(client)
	host := net.JoinHostPort(sni, p.invisiblePort)
	if sni == "" || p.decrypts(host) {
		p.serveMITM(ctx, conn, "", clientAddr, nil)
		return
	}
	flow := p.startTunnelFlow(host, clientAddr)
	dest, err := p.DialTunnel(ctx, host)
	if err != nil {
		conn.Close()
		p.failFlow(flow, err.Error())
		return
	}
	p.tunnel(flow, conn, dest)
}

// peekSNI reads a TLS ClientHello from c. It returns the server name in it, ""
// when there is none, and a connection on which the hello is still unread.
func peekSNI(c net.Conn) (string, net.Conn) {
	var seen bytes.Buffer
	var sni string
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_ = tls.Server(helloConn{Conn: c, r: io.TeeReader(c, &seen)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = strings.ToLower(h.ServerName)
			return nil, errors.New("only the name was wanted")
		},
	}).Handshake()
	_ = c.SetReadDeadline(time.Time{})
	n := seen.Len()
	br := bufio.NewReaderSize(&seen, n)
	_, _ = br.Peek(n) // fills br, which readBufferedConn empties before reading c
	return sni, &readBufferedConn{Conn: c, br: br}
}

// helloConn lets a TLS server read a ClientHello but not answer it.
type helloConn struct {
	net.Conn
	r io.Reader
}

func (c helloConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c helloConn) Write(p []byte) (int, error) { return len(p), nil }

func (l *invisibleListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		l.errMu.Lock()
		defer l.errMu.Unlock()
		if l.err != nil {
			return nil, l.err
		}
		return nil, net.ErrClosed
	}
}

func (l *invisibleListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		err = l.Listener.Close()
	})
	return err
}
