package proxy

import (
	"bufio"
	"context"
	"errors"
	"net"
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
//     using the ClientHello's SNI as the upstream host on port 443.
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
		l.p.serveMITM(context.Background(), conn, "", c.RemoteAddr().String(), nil)
		return
	}
	select {
	case l.conns <- conn:
	case <-l.done:
		c.Close()
	}
}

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
