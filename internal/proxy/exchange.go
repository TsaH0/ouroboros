package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/TsaH0/ouroboros/internal/httpenc"
	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
	"github.com/TsaH0/ouroboros/internal/scope"
)

// inbound is one client request, whatever protocol carried it.
type inbound struct {
	ctx        context.Context
	req        *http.Request // body not yet read
	scheme     string        // http or https
	host       string        // upstream authority
	proto      model.Protocol
	tls        *model.TLSInfo
	rawHead    []byte // exact request line + headers, when the transport kept them
	clientAddr string
	// onClientGone, when set, calls its argument once the client disconnects.
	// It takes over reading the connection, which cannot be reused after.
	// Transports whose ctx already ends on disconnect leave it nil.
	onClientGone func(func())
}

// reply is an answer to the client.
type reply struct {
	status int
	header http.Header
	body   io.Reader
	length int64 // exact body length, or -1 when unknown
	// live marks an open-ended stream: every piece is delivered as it arrives.
	live bool
	// trailer returns the trailers; it is called after body reached its end.
	// Transports that must announce trailers up front also call it before.
	trailer func() http.Header
}

func (r *reply) trailers() http.Header {
	if r.trailer == nil {
		return nil
	}
	return r.trailer()
}

// sink writes the proxy's answer back to the client.
type sink interface {
	writeResponse(r *reply) error
	writeError(status int, text string)
}

// writerSink answers through an http.ResponseWriter (plain HTTP and h2).
type writerSink struct{ w http.ResponseWriter }

func (s writerSink) writeResponse(r *reply) error {
	dst := s.w.Header()
	copyHeaders(dst, r.header)
	if r.length >= 0 {
		dst.Set("Content-Length", strconv.FormatInt(r.length, 10))
	}
	s.w.WriteHeader(r.status)
	var w io.Writer = s.w
	if f, ok := s.w.(http.Flusher); ok && r.live {
		f.Flush()
		w = flushWriter{w: s.w, f: f}
	}
	if _, err := io.Copy(w, r.body); err != nil {
		return err
	}
	for k, v := range r.trailers() {
		dst[http.TrailerPrefix+k] = v
	}
	return nil
}

// flushWriter passes every write on immediately.
type flushWriter struct {
	w io.Writer
	f http.Flusher
}

func (w flushWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.f.Flush()
	return n, err
}

func (s writerSink) writeError(status int, text string) { http.Error(s.w, text, status) }

// h1Sink answers on a raw HTTP/1.1 connection (the MITM keep-alive loop).
type h1Sink struct {
	bw     *bufio.Writer
	method string
}

func (s *h1Sink) writeResponse(r *reply) error {
	resp := &http.Response{
		StatusCode: r.status, ProtoMajor: 1, ProtoMinor: 1, Proto: "HTTP/1.1",
		Header: r.header, Body: io.NopCloser(r.body), ContentLength: r.length,
		Request: &http.Request{Method: s.method}, Close: r.live,
	}
	resp.Header.Del("Transfer-Encoding")
	if r.length >= 0 {
		resp.Header.Set("Content-Length", strconv.FormatInt(r.length, 10))
	} else {
		// Length unknown: re-frame as chunked, the only framing with trailers.
		resp.Header.Del("Content-Length")
		resp.TransferEncoding = []string{"chunked"}
		resp.Trailer = r.trailers()
	}
	var w io.Writer = s.bw
	if r.live {
		w = chunkFlusher{s.bw}
	}
	if err := resp.Write(w); err != nil {
		return err
	}
	return s.bw.Flush()
}

// chunkFlusher flushes after the response head and after every chunk, both of
// which http.Response.Write ends with a separate CRLF write.
type chunkFlusher struct{ bw *bufio.Writer }

func (w chunkFlusher) Write(p []byte) (int, error) {
	n, err := w.bw.Write(p)
	if err == nil && string(p) == "\r\n" {
		err = w.bw.Flush()
	}
	return n, err
}

func (s *h1Sink) writeError(status int, text string) { writeMITMError(s.bw, status, text) }

func writeMITMError(bw *bufio.Writer, status int, text string) {
	body := text + "\n"
	_, _ = fmt.Fprintf(bw, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
	_ = bw.Flush()
}

// targetURL is the absolute upstream URL of an inbound request.
func (in *inbound) targetURL() *url.URL {
	r := in.req
	if r.URL.IsAbs() && in.scheme == "http" {
		u := *r.URL
		u.Host = trimDefaultPort(u.Scheme, u.Host)
		return &u
	}
	return &url.URL{
		Scheme:     in.scheme,
		Host:       trimDefaultPort(in.scheme, in.host),
		Path:       r.URL.Path,
		RawPath:    r.URL.RawPath,
		RawQuery:   r.URL.RawQuery,
		ForceQuery: r.URL.ForceQuery,
	}
}

// trimDefaultPort drops the port a client leaves out of the Host header.
func trimDefaultPort(scheme, host string) string {
	if scheme == "https" {
		return strings.TrimSuffix(host, ":443")
	}
	return strings.TrimSuffix(host, ":80")
}

// headers returns a copy of the request headers. The Host header is included
// only when it says something the URL does not, as with virtual host tests.
func (in *inbound) headers(target *url.URL) http.Header {
	h := in.req.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	if host := in.req.Host; host != "" && !strings.EqualFold(trimDefaultPort(in.scheme, host), target.Host) {
		h.Set("Host", host)
	}
	return h
}

// upstreamHeaders fills the headers of an upstream request from those of the
// client's, so that the server sees what the client sent and nothing that
// net/http would add on its own.
func upstreamHeaders(out *http.Request, h http.Header) {
	copyHeaders(out.Header, h)
	trailers := headerHasToken(h, "Te", "trailers")
	removeHopHeaders(out.Header)
	if trailers {
		out.Header.Set("Te", "trailers") // gRPC servers insist on it
	}
	out.Header.Del("Expect")
	if host := h.Get("Host"); host != "" {
		out.Host = host
	}
	out.Header.Del("Host")
	if _, ok := out.Header["User-Agent"]; !ok {
		out.Header["User-Agent"] = []string{""} // "" keeps net/http's own out
	}
	for i, v := range out.Header["Accept-Encoding"] {
		out.Header["Accept-Encoding"][i] = httpenc.FilterAccept(v)
	}
}

// liveTypes are media types whose bodies are streams that may never end, so
// they are passed on as they arrive instead of being read first.
var liveTypes = []string{"text/event-stream", "multipart/x-mixed-replace", "application/grpc",
	"application/x-ndjson", "application/ndjson", "application/jsonl", "application/stream+json"}

func isLive(h http.Header) bool {
	mime := model.MIMEOf(h)
	for _, t := range liveTypes {
		if mime == t || t == "application/grpc" && strings.HasPrefix(mime, "application/grpc") {
			return true
		}
	}
	return false
}

// capture keeps the first limit bytes that pass through it.
type capture struct {
	r         io.Reader
	limit     int64
	buf       bytes.Buffer
	truncated bool
}

func (c *capture) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	keep := min(int64(n), c.limit-int64(c.buf.Len()))
	c.buf.Write(p[:keep])
	c.truncated = c.truncated || keep < int64(n)
	return n, err
}

// eofReader notes when the body it wraps has been read to its end.
type eofReader struct {
	io.Reader
	done atomic.Bool
}

func (r *eofReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		r.done.Store(true)
	}
	return n, err
}

// sendable reports whether status can be the final status of a response.
func sendable(status int) bool { return status >= 200 && status <= 999 }

// bodyless reports whether a response to method with status has no body even
// when its headers declare a length (HEAD, 1xx, 204, 304).
func bodyless(method string, status int) bool {
	return method == http.MethodHead || status < 200 || status == http.StatusNoContent || status == http.StatusNotModified
}

// exchange runs one request through the pipeline:
//
//	capture → request hooks → request intercept → upstream →
//	response hooks → response intercept → record → client
//
// It reports whether the client connection may be reused.
func (p *Proxy) exchange(in *inbound, out sink) bool {
	start := time.Now()
	r := in.req
	limit := p.bodyLimit()

	reqHead, reqTruncated, err := readBodyPrefix(r.Body, limit)
	if err != nil {
		out.writeError(http.StatusBadRequest, "failed to read request body")
		return false
	}
	target := in.targetURL()
	reqBody := captured(reqHead, reqTruncated, limit)

	reqMsg := &model.Message{
		Method:      r.Method,
		URL:         target.String(),
		HTTPVersion: formatHTTPVersion(r.ProtoMajor, r.ProtoMinor),
		Headers:     in.headers(target),
		Body:        reqBody,
	}
	if in.rawHead != nil {
		reqMsg.Raw = append(append([]byte(nil), in.rawHead...), reqBody...)
	}
	flow := &model.Flow{
		ID:         NewID(),
		StartTime:  start,
		ClientAddr: in.clientAddr,
		Scheme:     in.scheme,
		Host:       target.Host,
		Request:    reqMsg,
		State:      model.FlowPending,
		Source:     model.SourceProxy,
		Protocol:   in.proto,
		TLS:        in.tls,
	}
	if reqTruncated {
		flow.AddTag(model.TagRequestTruncated)
	}
	if p.scope != nil {
		flow.ScopeStatus = p.scope.Status(target)
	}
	p.publish(msg.FlowStarted{Flow: flow.Snapshot()})

	preq := &Request{Method: r.Method, URL: target, Header: in.headers(target), Body: reqBody, Truncated: reqTruncated}
	p.runRequestHooks(in.ctx, flow, preq)

	if !p.holdRequest(in.ctx, flow, preq, out) {
		return false
	}

	// The body may have been edited, so its length comes from the bytes
	// actually sent, not from the client's original request.
	var body io.Reader
	var streamed *eofReader
	length := int64(len(preq.Body))
	if preq.Truncated {
		streamed = &eofReader{Reader: r.Body}
		body = forwardBody(reqHead, true, streamed)
		length = r.ContentLength // streamed on unchanged (-1 = chunked)
	} else {
		body = bytes.NewReader(preq.Body)
	}
	ctx, cancel := context.WithCancel(in.ctx)
	defer cancel()
	outReq, err := http.NewRequestWithContext(ctx, preq.Method, preq.URL.String(), body)
	if err != nil {
		p.failFlow(flow, err.Error())
		out.writeError(http.StatusBadGateway, "failed to create upstream request")
		return false
	}
	outReq.ContentLength = length
	if length == 0 {
		outReq.Body = http.NoBody
	}
	upstreamHeaders(outReq, preq.Header)

	rt := p.transport
	if in.proto == model.ProtoHTTP2 && p.transportH2 != nil {
		rt = p.transportH2
	}
	resp, err := rt.RoundTrip(outReq)
	if err != nil {
		p.failFlow(flow, err.Error())
		out.writeError(http.StatusBadGateway, "upstream request failed")
		return false
	}
	defer resp.Body.Close()
	if !sendable(resp.StatusCode) {
		p.failFlow(flow, fmt.Sprintf("upstream sent status %d", resp.StatusCode))
		out.writeError(http.StatusBadGateway, "invalid upstream status")
		return false
	}
	if isLive(resp.Header) && !bodyless(preq.Method, resp.StatusCode) {
		if in.onClientGone != nil {
			in.onClientGone(cancel)
		}
		p.relayLive(in, out, flow, preq, resp)
		return false
	}

	respHead, respTruncated, err := readBodyPrefix(resp.Body, limit)
	if err != nil {
		p.failFlow(flow, err.Error())
		out.writeError(http.StatusBadGateway, "failed to read upstream response")
		return false
	}
	respBody := captured(respHead, respTruncated, limit)
	if respTruncated {
		flow.AddTag(model.TagResponseTruncated)
	}
	flow.Response = &model.Message{
		StatusCode:  resp.StatusCode,
		HTTPVersion: formatHTTPVersion(resp.ProtoMajor, resp.ProtoMinor),
		Headers:     cloneHeaders(resp.Header),
		Body:        respBody,
	}
	presp := &Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Body: respBody, Truncated: respTruncated}
	if presp.Header == nil {
		presp.Header = http.Header{}
	}
	bodyEdited := p.runResponseHooks(in.ctx, flow, preq, presp)

	if !respTruncated && p.shouldInterceptResponse(flow) {
		flow.State = model.FlowIntercepted
		p.saveFlow(flow)
		dec, reason := waitFor(in.ctx, p, &p.respCh, flow.ID, responseDecision{Action: "drop"},
			msg.ResponseInterceptionRequired{FlowID: flow.ID, Flow: flow.Snapshot()})
		if dec.Action == "drop" {
			flow.State = model.FlowDropped
			flow.Error = strings.TrimSpace("response dropped " + reason)
			p.finalizeFlow(flow)
			out.writeError(http.StatusBadGateway, "response dropped by intercept")
			return false
		}
		if e := dec.Edited; e != nil {
			if sendable(e.StatusCode) {
				presp.StatusCode = e.StatusCode
			}
			if e.Headers != nil {
				presp.Header = http.Header(e.Headers)
			}
			if e.Body != nil {
				presp.Body = e.Body
				bodyEdited = true
			}
			flow.Response.StatusCode = presp.StatusCode
			flow.Response.Headers = cloneHeaders(presp.Header)
			flow.Response.Body = presp.Body
			flow.AddTag(model.TagEdited)
		}
	}

	flow.State = model.FlowCompleted
	flow.Duration = time.Since(start)
	p.finalizeFlow(flow)

	h := presp.Header.Clone()
	removeHopHeaders(h)
	if bodyless(preq.Method, presp.StatusCode) && !bodyEdited {
		err = writeBodyless(out, presp.StatusCode, h)
	} else {
		rep := &reply{status: presp.StatusCode, header: h, body: bytes.NewReader(presp.Body), length: int64(len(presp.Body)),
			trailer: func() http.Header { return resp.Trailer }}
		if presp.Truncated {
			rep.body, rep.length = forwardBody(respHead, true, resp.Body), resp.ContentLength
		} else if len(resp.Trailer) > 0 {
			rep.length = -1
		}
		p.mustWrite(out, rep)
	}
	// Bytes of an upload nobody read are still on the wire: the server answered
	// early, or the user replaced the body. The transport may even be reading
	// them, so the connection cannot carry another request.
	return err == nil && (!reqTruncated || streamed != nil && streamed.done.Load())
}

// holdRequest pauses a request that an intercept rule matches until the user
// decides, and applies the edits. It reports whether the request may be sent;
// when not, it has recorded the flow and answered the client.
func (p *Proxy) holdRequest(ctx context.Context, flow *model.Flow, preq *Request, out sink) bool {
	if !p.shouldIntercept(flow) {
		return true
	}
	flow.State = model.FlowIntercepted
	p.saveFlow(flow)
	result, reason := waitFor(ctx, p, &p.interceptCh, flow.ID, InterceptResult{Action: "drop"},
		msg.InterceptionRequired{FlowID: flow.ID})
	if result.Action == "drop" {
		flow.State = model.FlowDropped
		flow.Error = reason
		p.finalizeFlow(flow)
		if reason == "intercept timeout" {
			out.writeError(http.StatusGatewayTimeout, "intercept timeout")
		} else {
			out.writeError(http.StatusForbidden, "intercepted and dropped")
		}
		return false
	}
	if e := result.Edited; e != nil {
		if err := p.applyRequestEdits(flow, preq, e); err != nil {
			p.failFlow(flow, err.Error())
			out.writeError(http.StatusForbidden, "edited request refused: "+err.Error())
			return false
		}
	}
	flow.State = model.FlowPending
	return true
}

// mustWrite sends r and aborts the client's connection when that fails half
// way, so that a cut-off body is never mistaken for a complete one.
func (p *Proxy) mustWrite(out sink, r *reply) {
	if err := out.writeResponse(r); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// relayLive passes an open-ended response on as it arrives and records what
// was seen once it ends. Hooks see the headers only and it is never held for
// interception, because its body has no end to wait for.
func (p *Proxy) relayLive(in *inbound, out sink, flow *model.Flow, preq *Request, resp *http.Response) {
	flow.Response = &model.Message{
		StatusCode:  resp.StatusCode,
		HTTPVersion: formatHTTPVersion(resp.ProtoMajor, resp.ProtoMinor),
		Headers:     cloneHeaders(resp.Header),
	}
	presp := &Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Truncated: true}
	p.runResponseHooks(in.ctx, flow, preq, presp)
	h := presp.Header.Clone()
	removeHopHeaders(h)

	body := &capture{r: resp.Body, limit: p.bodyLimit()}
	defer func() {
		flow.Response.Body = body.buf.Bytes()
		if body.truncated {
			flow.AddTag(model.TagResponseTruncated)
		}
		flow.State = model.FlowCompleted
		p.finalizeFlow(flow)
	}()
	p.mustWrite(out, &reply{status: presp.StatusCode, header: h, body: body, length: resp.ContentLength, live: true,
		trailer: func() http.Header { return resp.Trailer }})
}

// writeBodyless sends a response that has no body while keeping its declared
// Content-Length header as-is.
func writeBodyless(out sink, status int, h http.Header) error {
	switch s := out.(type) {
	case writerSink:
		copyHeaders(s.w.Header(), h)
		s.w.WriteHeader(status)
		return nil
	case *h1Sink:
		resp := &http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Proto: "HTTP/1.1",
			Header: h, Body: http.NoBody, Request: &http.Request{Method: s.method}}
		if cl := h.Get("Content-Length"); cl != "" {
			resp.ContentLength, _ = strconv.ParseInt(cl, 10, 64)
		}
		if err := resp.Write(s.bw); err != nil {
			return err
		}
		return s.bw.Flush()
	}
	return out.writeResponse(&reply{status: status, header: h, body: http.NoBody})
}

// ErrRetarget is returned when an edited URL leaves the authorized scope.
var ErrRetarget = errors.New("edited URL is out of scope")

// ResolveEditedURL resolves the URL typed for a paused request against the
// original one. It refuses to move the request out of scope: the new URL must
// be in scope, unless the original already was not and the host is unchanged.
// sc may be nil, which disables the scope check.
func ResolveEditedURL(sc scope.Service, base *url.URL, raw string) (*url.URL, error) {
	ref, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("edited URL: %w", err)
	}
	u := base.ResolveReference(ref)
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("edited URL %q must be an http or https URL with a host", raw)
	}
	if sc != nil && sc.Status(u) != model.ScopeInScope {
		sameHost := strings.EqualFold(u.Host, base.Host)
		if !sameHost || sc.Status(base) == model.ScopeInScope {
			return nil, fmt.Errorf("%w: %s", ErrRetarget, u.Host+u.Path)
		}
	}
	return u, nil
}

// applyRequestEdits applies the user's edits to the outgoing request and
// mirrors them in the flow. Nil fields of e are left as captured.
func (p *Proxy) applyRequestEdits(flow *model.Flow, preq *Request, e *msg.EditedRequest) error {
	if e.Method == "" && e.URL == "" && e.Headers == nil && e.Body == nil {
		return nil // reviewed but unchanged: keep the raw capture
	}
	if e.URL != "" {
		u, err := ResolveEditedURL(p.scope, preq.URL, e.URL)
		if err != nil {
			return err
		}
		preq.URL = u
		flow.Request.URL = u.String()
		p.retarget(flow, u)
	}
	if e.Method != "" {
		preq.Method = e.Method
		flow.Request.Method = e.Method
	}
	if e.Headers != nil {
		preq.Header = http.Header(e.Headers)
		flow.Request.Headers = e.Headers
	}
	if e.Body != nil {
		preq.Body, preq.Truncated = e.Body, false
		flow.Request.Body = e.Body
	}
	flow.Request.Raw = nil
	flow.AddTag(model.TagEdited)
	return nil
}

// retarget records that flow now goes to u.
func (p *Proxy) retarget(flow *model.Flow, u *url.URL) {
	flow.Scheme, flow.Host = u.Scheme, u.Host
	if p.scope != nil {
		flow.ScopeStatus = p.scope.Status(u)
	}
}

// runRequestHooks applies the request hooks and mirrors any change into the
// flow record (tagged "modified").
func (p *Proxy) runRequestHooks(ctx context.Context, flow *model.Flow, preq *Request) {
	hooks := p.hooks.Load()
	if hooks == nil || len(hooks.Request) == 0 {
		return
	}
	before := cloneRequest(preq)
	fc := &FlowContext{ID: flow.ID, Host: flow.Host, Scheme: flow.Scheme}
	for _, h := range hooks.Request {
		snapshot := cloneRequest(preq)
		if err := safeHook(func() error {
			if err := h.OnRequest(ctx, fc, preq); err != nil || preq.URL == nil {
				return err
			}
			if raw := preq.URL.String(); raw != snapshot.URL.String() {
				u, err := ResolveEditedURL(p.scope, snapshot.URL, raw)
				if err != nil {
					return err
				}
				preq.URL = u
			}
			return nil
		}); err != nil {
			*preq = *snapshot
			flow.AddTag(model.TagHookError)
			flow.Notes = strings.TrimSpace(flow.Notes + "\n" + h.Name() + ": " + err.Error())
		}
	}
	if preq.Truncated {
		preq.Body = before.Body // the streamed body cannot be rewritten
	}
	if preq.URL == nil {
		preq.URL = before.URL
	}
	if !requestChanged(before, preq) {
		return
	}
	flow.Request.Method = preq.Method
	flow.Request.URL = preq.URL.String()
	flow.Request.Headers = cloneHeaders(preq.Header)
	flow.Request.Body = preq.Body
	flow.Request.Raw = nil
	p.retarget(flow, preq.URL)
	flow.AddTag(model.TagModified)
}

// maxDecodedBody bounds the decompressed body handed to response hooks.
const maxDecodedBody = 32 << 20

// runResponseHooks applies the response hooks; it reports whether the body
// changed. Hooks see a compressed body decompressed; it is sent on that way
// only when a hook changed it.
func (p *Proxy) runResponseHooks(ctx context.Context, flow *model.Flow, preq *Request, presp *Response) bool {
	hooks := p.hooks.Load()
	if hooks == nil || len(hooks.Response) == 0 {
		return false
	}
	wireBody, decoded := presp.Body, false
	if !presp.Truncated {
		if b, complete, err := httpenc.Decode(presp.Header, presp.Body, maxDecodedBody); err == nil && complete {
			presp.Body, decoded = b, true
		}
	}
	before := &Response{StatusCode: presp.StatusCode, Header: presp.Header.Clone(), Body: presp.Body, Truncated: presp.Truncated}
	fc := &FlowContext{ID: flow.ID, Host: flow.Host, Scheme: flow.Scheme, Request: preq}
	for _, h := range hooks.Response {
		snapshot := &Response{StatusCode: presp.StatusCode, Header: presp.Header.Clone(), Body: presp.Body, Truncated: presp.Truncated}
		if err := safeHook(func() error {
			if err := h.OnResponse(ctx, fc, presp); err != nil {
				return err
			}
			if !sendable(presp.StatusCode) {
				return fmt.Errorf("invalid response status %d", presp.StatusCode)
			}
			return nil
		}); err != nil {
			*presp = *snapshot
			flow.AddTag(model.TagHookError)
			flow.Notes = strings.TrimSpace(flow.Notes + "\n" + h.Name() + ": " + err.Error())
		}
	}
	if presp.Truncated {
		presp.Body = before.Body
	}
	if decoded {
		const ce = "Content-Encoding"
		if bytes.Equal(before.Body, presp.Body) && slices.Equal(before.Header.Values(ce), presp.Header.Values(ce)) {
			presp.Body, before.Body = wireBody, wireBody
		} else {
			presp.Header.Del(ce)
		}
	}
	if !responseChanged(before, presp) {
		return false
	}
	flow.Response.StatusCode = presp.StatusCode
	flow.Response.Headers = cloneHeaders(presp.Header)
	flow.Response.Body = presp.Body
	flow.AddTag(model.TagModified)
	return !bytes.Equal(before.Body, presp.Body)
}

// safeHook runs a hook, turning a panic into an error so one faulty
// extension cannot take the proxy down.
func safeHook(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("hook panic: %v", r)
		}
	}()
	return fn()
}
