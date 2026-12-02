package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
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

func writeMITMError(bw *bufio.Writer, status int, msg string) {
	body := msg + "\n"
	_, _ = fmt.Fprintf(bw, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
	_ = bw.Flush()
}

// mitmConnect handles CONNECT with MITM interception.
func (p *Proxy) mitmConnect(w http.ResponseWriter, r *http.Request, flow *model.Flow, host string) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		flow.Error = "hijacking not supported"
		flow.State = model.FlowFailed
		p.finalizeFlow(flow, nil)
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, bufrw, err := hijacker.Hijack()
	if err != nil {
		flow.Error = err.Error()
		flow.State = model.FlowFailed
		p.finalizeFlow(flow, nil)
		return
	}

	// Wrap with buffered reader so TLS reads any data the HTTP server already buffered.
	bufConn := &readBufferedConn{Conn: clientConn, br: bufrw.Reader}

	// Send 200 before TLS handshake.
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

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
			return SignHost(p.ca, sni)
		},
		NextProtos: []string{"http/1.1"},
	}

	tlsConn := tls.Server(bufConn, tlsConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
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
		hint := "hint: install CA: go run ./cmd/ouroboros --install-ca | sudo tee /usr/local/share/ca-certificates/ouroboros.crt && sudo update-ca-certificates (or import ca.pem in browser); then restart browser"
		fault := "browser"
		if !isBrowserFault && !isTimeout && p.ca == nil {
			fault = "proxy (CA not loaded)"
			hint = "proxy fault: CA failed to load — check ~/.config/ouroboros/ca.pem"
		} else if !isBrowserFault && strings.Contains(lower, "cert") {
			fault = "proxy (cert gen)"
		}
		if isTimeout {
			fault = "browser/timeout"
		}
		flow.Error = "TLS handshake failed for " + host + ": " + errStr + " [" + fault + " fault] — " + hint
		flow.State = model.FlowFailed
		p.finalizeFlow(flow, nil)
		clientConn.Close()
		return
	}

	defer func() {
		tlsConn.Close()
		clientConn.Close()
	}()

	// Read requests in a loop (HTTP/1.1 keep-alive).
	br := bufio.NewReader(tlsConn)
	bw := bufio.NewWriter(tlsConn)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(30 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			break // EOF or connection closed
		}
		_ = tlsConn.SetReadDeadline(time.Time{})

		start := time.Now()
		subFlowID := newULID()
		reqHost := host

		// Capture at most limit bytes. A longer body keeps its unread rest in
		// req.Body, which is streamed upstream and drained by req.Body.Close()
		// before the next keep-alive request is read.
		limit := p.bodyLimit()
		reqHead, reqTruncated, readErr := readBodyPrefix(req.Body, limit)
		if readErr != nil {
			req.Body.Close()
			writeMITMError(bw, http.StatusBadRequest, "failed to read request body")
			break
		}
		reqBody := captured(reqHead, reqTruncated, limit)

		reqMsg := &model.Message{
			Method:      req.Method,
			URL:         "https://" + reqHost + req.URL.RequestURI(),
			HTTPVersion: formatHTTPVersion(req.ProtoMajor, req.ProtoMinor),
			Headers:     cloneHeaders(req.Header),
			Body:        reqBody,
		}

		subFlow := &model.Flow{
			ID:         subFlowID,
			StartTime:  start,
			ClientAddr: r.RemoteAddr,
			Scheme:     "https",
			Host:       reqHost,
			Request:    reqMsg,
			State:      model.FlowPending,
		}
		if p.scope != nil {
			scopeURL := &url.URL{Scheme: "https", Host: reqHost, Path: req.URL.Path}
			subFlow.ScopeStatus = p.scope.Status(scopeURL)
		}
		p.sendEvent(msg.FlowStarted{Flow: subFlow})

		// Check intercept.
		var edited *msg.EditedRequest
		if p.shouldIntercept(subFlow) {
			subFlow.State = model.FlowIntercepted
			_ = p.store.SaveFlow(context.Background(), subFlow)
			p.sendEvent(msg.InterceptionRequired{FlowID: subFlow.ID})

			result, reason := p.waitForIntercept(r.Context(), subFlow.ID)
			if result.Action == "drop" {
				subFlow.State = model.FlowDropped
				if reason != "" {
					subFlow.Error = reason
				}
				p.finalizeFlow(subFlow, nil)
				if reason == "intercept timeout" {
					writeMITMError(bw, http.StatusGatewayTimeout, "intercept timeout")
				} else {
					writeMITMError(bw, http.StatusForbidden, "intercepted and dropped")
				}
				break
			}
			edited = result.Edited

			if edited != nil {
				if edited.Method != "" {
					req.Method = edited.Method
					subFlow.Request.Method = edited.Method
				}
				if edited.URL != "" {
					subFlow.Request.URL = edited.URL
					if u, parseErr := url.Parse(edited.URL); parseErr == nil {
						req.URL = u
					}
				}
				if edited.Headers != nil {
					req.Header = http.Header(edited.Headers)
					subFlow.Request.Headers = edited.Headers
				}
				if edited.Body != nil {
					reqHead, reqTruncated = edited.Body, false
					subFlow.Request.Body = edited.Body
				}
			}
		}

		// Build upstream URL using local reqHost so editing one request's host
		// never corrupts subsequent keep-alive requests on this connection.
		targetURL := &url.URL{
			Scheme:   "https",
			Host:     reqHost,
			Path:     req.URL.Path,
			RawQuery: req.URL.RawQuery,
		}
		if edited != nil && edited.URL != "" {
			if u, parseErr := url.Parse(edited.URL); parseErr == nil {
				targetURL.Path = u.Path
				targetURL.RawQuery = u.RawQuery
				if u.Host != "" {
					targetURL.Host = u.Host
					reqHost = u.Host
				}
			}
		}

		// Forward upstream.
		outReq, err := http.NewRequestWithContext(r.Context(), req.Method, targetURL.String(), forwardBody(reqHead, reqTruncated, req.Body))
		if err != nil {
			req.Body.Close()
			subFlow.Error = err.Error()
			subFlow.State = model.FlowFailed
			p.finalizeFlow(subFlow, nil)
			writeMITMError(bw, http.StatusBadGateway, "failed to create upstream request")
			break
		}
		copyHeaders(outReq.Header, req.Header)
		removeHopHeaders(outReq.Header)
		outReq.ContentLength = int64(len(reqHead))
		if reqTruncated {
			// Streamed on unchanged: keep the client's declared length (-1 = chunked).
			outReq.ContentLength = req.ContentLength
		}
		outReq.RequestURI = ""

		resp, err := p.transport.RoundTrip(outReq)
		if err != nil {
			req.Body.Close()
			subFlow.Error = err.Error()
			subFlow.State = model.FlowFailed
			p.finalizeFlow(subFlow, nil)
			writeMITMError(bw, http.StatusBadGateway, "upstream request failed")
			break
		}

		upstreamBody := resp.Body
		respHead, respTruncated, respReadErr := readBodyPrefix(upstreamBody, limit)
		if respReadErr != nil {
			upstreamBody.Close()
			req.Body.Close()
			subFlow.Error = respReadErr.Error()
			subFlow.State = model.FlowFailed
			p.finalizeFlow(subFlow, nil)
			writeMITMError(bw, http.StatusBadGateway, "failed to read upstream response")
			break
		}

		respMsg := &model.Message{
			StatusCode:  resp.StatusCode,
			HTTPVersion: formatHTTPVersion(resp.ProtoMajor, resp.ProtoMinor),
			Headers:     cloneHeaders(resp.Header),
			Body:        captured(respHead, respTruncated, limit),
		}

		subFlow.Response = respMsg
		subFlow.State = model.FlowCompleted
		subFlow.Duration = time.Since(start)
		p.finalizeFlow(subFlow, nil)

		// Normalize the upstream response to the HTTP/1.1 client connection.
		resp.Proto = "HTTP/1.1"
		resp.ProtoMajor = 1
		resp.ProtoMinor = 1
		resp.Header.Del("Transfer-Encoding")
		resp.TransferEncoding = nil
		if !respTruncated || resp.ContentLength < 0 {
			if respTruncated {
				// Length unknown and too large to buffer: re-frame as chunked.
				resp.TransferEncoding = []string{"chunked"}
				resp.ContentLength = -1
				resp.Header.Del("Content-Length")
			} else {
				resp.ContentLength = int64(len(respHead))
			}
		}
		if resp.ContentLength >= 0 {
			resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
		}
		resp.Body = io.NopCloser(forwardBody(respHead, respTruncated, upstreamBody))
		writeErr := resp.Write(bw)
		upstreamBody.Close()
		req.Body.Close()
		if writeErr != nil {
			break
		}
		if err := bw.Flush(); err != nil {
			break
		}
	}
}
