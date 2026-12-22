package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
)

// readBufferedConn wraps a net.Conn and a bufio.Reader, reading from the
// buffered reader first before falling through to the raw connection.
type readBufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (r *readBufferedConn) Read(p []byte) (int, error) {
	if r.br.Buffered() > 0 {
		return r.br.Read(p)
	}
	return r.Conn.Read(p)
}

// CloseWrite half-closes the connection, or closes it when that is all the
// underlying connection can do.
func (r *readBufferedConn) CloseWrite() error {
	if cw, ok := r.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return r.Conn.Close()
}

// maxRequestHead bounds the request line plus headers read by the MITM loop.
const maxRequestHead = 1 << 20

// serveMITM terminates TLS on conn with a certificate for host (or the
// client's SNI when host is empty, for invisible proxying) and serves the
// decrypted HTTP/1.1 or h2 traffic through the pipeline. connectFlow, when
// non-nil, is the CONNECT flow and records a failed handshake.
func (p *Proxy) serveMITM(ctx context.Context, conn net.Conn, host, clientAddr string, connectFlow *model.Flow) {
	defer conn.Close()
	protos := []string{"http/1.1"}
	if p.opts.Load().EnableHTTP2 {
		protos = []string{"h2", "http/1.1"}
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni := hello.ServerName
			if sni == "" {
				sni = host
			}
			if h, _, err := net.SplitHostPort(sni); err == nil {
				sni = h
			}
			sni = strings.ToLower(strings.TrimSpace(sni))
			if sni == "" {
				return nil, errors.New("no SNI and no CONNECT host")
			}
			return SignHost(p.ca, sni)
		},
		NextProtos: protos,
	}

	tlsConn := tls.Server(conn, tlsConfig)
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := tlsConn.HandshakeContext(hctx)
	cancel()
	if err != nil {
		if connectFlow != nil {
			p.failFlow(connectFlow, describeHandshakeError(host, err, p.ca != nil))
		}
		return
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	if host == "" {
		host = net.JoinHostPort(state.ServerName, p.invisiblePort)
	}
	info := &model.TLSInfo{
		Version:     tls.VersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		ServerName:  state.ServerName,
		ALPN:        state.NegotiatedProtocol,
	}
	if state.NegotiatedProtocol == "h2" {
		p.serveMITMHTTP2(tlsConn, host, clientAddr, info)
		return
	}
	p.serveMITMHTTP1(ctx, tlsConn, host, clientAddr, info)
}

func describeHandshakeError(host string, err error, haveCA bool) string {
	errStr := err.Error()
	lower := strings.ToLower(errStr)
	isBrowserFault := strings.Contains(lower, "unknown authority") ||
		strings.Contains(lower, "bad certificate") ||
		strings.Contains(lower, "certificate signed by unknown") ||
		strings.Contains(lower, "unknown ca") ||
		strings.Contains(lower, "alert") ||
		strings.Contains(lower, "eof") ||
		strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "no such host")
	isTimeout := strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline")
	hint := "hint: install CA: ouroboros --install-ca | sudo tee /usr/local/share/ca-certificates/ouroboros.crt && sudo update-ca-certificates (or import ca.pem in browser); then restart browser"
	fault := "browser"
	if !isBrowserFault && !isTimeout && !haveCA {
		fault = "proxy (CA not loaded)"
		hint = "proxy fault: CA failed to load — check ~/.config/ouroboros/ca.pem"
	} else if !isBrowserFault && strings.Contains(lower, "cert") {
		fault = "proxy (cert gen)"
	}
	if isTimeout {
		fault = "browser/timeout"
	}
	return "TLS handshake failed for " + host + ": " + errStr + " [" + fault + " fault] — " + hint
}

// serveMITMHTTP1 reads requests in a keep-alive loop with its own parser so
// the exact request head (header order, casing, spacing) is captured.
func (p *Proxy) serveMITMHTTP1(ctx context.Context, tlsConn *tls.Conn, host, clientAddr string, info *model.TLSInfo) {
	br := bufio.NewReader(tlsConn)
	bw := bufio.NewWriter(tlsConn)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(30 * time.Second))
		req, raw, err := readRequestHead(br)
		if err != nil {
			if !errors.Is(err, io.EOF) && !isTimeoutErr(err) && !errors.Is(err, net.ErrClosed) {
				writeMITMError(bw, http.StatusBadRequest, "malformed request")
			}
			return
		}
		_ = tlsConn.SetReadDeadline(time.Time{})

		if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
			_, _ = bw.WriteString("HTTP/1.1 100 Continue\r\n\r\n")
			_ = bw.Flush()
		}

		in := &inbound{ctx: ctx, req: req, scheme: "https", host: host, proto: model.ProtoHTTP1,
			tls: info, rawHead: raw, clientAddr: clientAddr,
			onClientGone: func(gone func()) {
				go func() {
					if _, err := br.Peek(1); err != nil {
						gone()
					}
				}()
			}}
		if isWebSocketUpgrade(req) {
			p.relayWebSocket(in, tlsConn, br)
			return
		}
		if !p.exchangeH1(in, &h1Sink{bw: bw, method: req.Method}) || req.Close {
			lingeringClose(tlsConn)
			return
		}
	}
}

// exchangeH1 runs exchange and turns its abort panic, which net/http handles
// for the other transports, into "close the connection".
func (p *Proxy) exchangeH1(in *inbound, out sink) (keep bool) {
	defer func() {
		if r := recover(); r != nil {
			if r != http.ErrAbortHandler { //nolint:errorlint // the sentinel itself is thrown
				panic(r)
			}
			keep = false
		}
	}()
	return p.exchange(in, out)
}

// lingeringClose ends the sending side and briefly discards what the client is
// still sending: closing with unread data resets the connection, which can
// destroy an answer the client has not read yet.
func lingeringClose(c *tls.Conn) {
	_ = c.CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = io.Copy(io.Discard, c)
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// readRequestHead reads one request head byte-for-byte and parses it. The
// returned request's Body reads the message body from br according to its
// framing (Content-Length or chunked).
func readRequestHead(br *bufio.Reader) (*http.Request, []byte, error) {
	var head bytes.Buffer
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			head.Write(line)
			if head.Len() > maxRequestHead {
				return nil, nil, errors.New("request head too large")
			}
			continue
		}
		if err != nil {
			if head.Len() > 0 && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, nil, err
		}
		// RFC 9112 §2.2: ignore empty lines before the request line.
		if head.Len() == 0 && (string(line) == "\r\n" || string(line) == "\n") {
			continue
		}
		head.Write(line)
		if head.Len() > maxRequestHead {
			return nil, nil, errors.New("request head too large")
		}
		if string(line) == "\r\n" || string(line) == "\n" {
			break
		}
	}
	raw := head.Bytes()
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return nil, nil, err
	}
	switch {
	case len(req.TransferEncoding) > 0 && req.TransferEncoding[0] == "chunked":
		req.Body = &chunkedBody{r: httputil.NewChunkedReader(br), br: br}
		req.ContentLength = -1
	case req.ContentLength > 0:
		req.Body = io.NopCloser(&exactReader{r: br, left: req.ContentLength})
	default:
		req.Body = http.NoBody
	}
	return req, raw, nil
}

// exactReader reads a body of a declared length. Unlike io.LimitReader it
// reports a connection that ends early as an error.
type exactReader struct {
	r    io.Reader
	left int64
}

func (e *exactReader) Read(p []byte) (int, error) {
	if e.left == 0 {
		return 0, io.EOF
	}
	n, err := e.r.Read(p[:min(int64(len(p)), e.left)])
	e.left -= int64(n)
	switch {
	case e.left == 0:
		err = io.EOF
	case errors.Is(err, io.EOF):
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// chunkedBody de-chunks a request body and, at its end, consumes the trailer
// section so the connection is positioned at the next request.
type chunkedBody struct {
	r   io.Reader
	br  *bufio.Reader
	err error // how the body ended: io.EOF, or what broke it
}

func (c *chunkedBody) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.r.Read(p)
	if errors.Is(err, io.EOF) {
		if terr := skipTrailers(c.br); terr != nil {
			err = terr
		}
	}
	c.err = err
	return n, err
}

// skipTrailers reads up to and including the empty line that ends a trailer
// section, which may be as long as a request head.
func skipTrailers(br *bufio.Reader) error {
	total, lineStart := 0, true
	for {
		line, err := br.ReadSlice('\n')
		if total += len(line); total > maxRequestHead {
			return errors.New("request trailers too large")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			lineStart = false
			continue
		}
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
		if lineStart && (string(line) == "\r\n" || string(line) == "\n") {
			return nil
		}
		lineStart = true
	}
}

func (c *chunkedBody) Close() error { return nil }

// serveMITMHTTP2 serves an h2 client connection with net/http's HTTP/2
// server; each stream runs through the same exchange pipeline. The *tls.Conn
// is handed over unwrapped because http.Server detects TLS (and so h2) by
// its concrete type; ConnState tells us when it is gone.
func (p *Proxy) serveMITMHTTP2(tlsConn *tls.Conn, host, clientAddr string, info *model.TLSInfo) {
	l := newOneConnListener(tlsConn)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p.exchange(&inbound{ctx: r.Context(), req: r, scheme: "https", host: host,
				proto: model.ProtoHTTP2, tls: info, clientAddr: clientAddr}, writerSink{w: w})
		}),
		IdleTimeout: 2 * time.Minute,
		ErrorLog:    log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				_ = l.Close()
			}
		},
	}
	go func() {
		select {
		case <-p.closing.Done():
			_ = srv.Close()
		case <-l.closed:
		}
	}()
	_ = srv.Serve(l)
}

// oneConnListener hands a single connection to http.Server, then blocks
// Accept until closed, which ends Serve.
type oneConnListener struct {
	conn      net.Conn
	once      sync.Once
	closed    chan struct{}
	closeOnce sync.Once
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{conn: c, closed: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
