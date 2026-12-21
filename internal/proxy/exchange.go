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
	"strconv"
	"strings"
	"time"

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
}

// sink writes the proxy's answer back to the client.
type sink interface {
	// writeResponse sends status, headers and body. length is the exact body
	// length, or -1 when unknown (the body is streamed).
	writeResponse(status int, h http.Header, body io.Reader, length int64) error
	writeError(status int, text string)
}

// writerSink answers through an http.ResponseWriter (plain HTTP and h2).
type writerSink struct{ w http.ResponseWriter }

func (s writerSink) writeResponse(status int, h http.Header, body io.Reader, length int64) error {
	dst := s.w.Header()
	copyHeaders(dst, h)
	if length >= 0 {
		dst.Set("Content-Length", strconv.FormatInt(length, 10))
	}
	s.w.WriteHeader(status)
	_, err := io.Copy(s.w, body)
	return err
}

func (s writerSink) writeError(status int, text string) { http.Error(s.w, text, status) }

// h1Sink answers on a raw HTTP/1.1 connection (the MITM keep-alive loop).
type h1Sink struct {
	bw     *bufio.Writer
	method string
}

func (s *h1Sink) writeResponse(status int, h http.Header, body io.Reader, length int64) error {
	resp := &http.Response{
		StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Proto: "HTTP/1.1",
		Header: h, Body: io.NopCloser(body), ContentLength: length,
		Request: &http.Request{Method: s.method},
	}
	resp.Header.Del("Transfer-Encoding")
	if length >= 0 {
		resp.Header.Set("Content-Length", strconv.FormatInt(length, 10))
	} else {
		// Length unknown and too large to buffer: re-frame as chunked.
		resp.Header.Del("Content-Length")
		resp.TransferEncoding = []string{"chunked"}
	}
	if err := resp.Write(s.bw); err != nil {
		return err
	}
	return s.bw.Flush()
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
		return &u
	}
	return &url.URL{
		Scheme:   in.scheme,
		Host:     in.host,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
}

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
		Headers:     cloneHeaders(r.Header),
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
		Host:       in.host,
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
		flow.ScopeStatus = p.scope.Status(&url.URL{Scheme: in.scheme, Host: in.host, Path: target.Path})
	}
	p.publish(msg.FlowStarted{Flow: flow})

	preq := &Request{Method: r.Method, URL: target, Header: r.Header.Clone(), Body: reqBody, Truncated: reqTruncated}
	if preq.Header == nil {
		preq.Header = http.Header{}
	}
	p.runRequestHooks(in.ctx, flow, preq)

	if p.shouldIntercept(flow) {
		flow.State = model.FlowIntercepted
		p.saveFlow(flow)
		result, reason := waitFor(in.ctx, p, &p.interceptCh, flow.ID, InterceptResult{Action: "drop"},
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
	}

	// The body may have been edited, so its length comes from the bytes
	// actually sent, not from the client's original request.
	var body io.Reader
	length := int64(len(preq.Body))
	if preq.Truncated {
		body = forwardBody(reqHead, true, r.Body)
		length = r.ContentLength // streamed on unchanged (-1 = chunked)
	} else {
		body = bytes.NewReader(preq.Body)
	}
	outReq, err := http.NewRequestWithContext(in.ctx, preq.Method, preq.URL.String(), body)
	if err != nil {
		p.failFlow(flow, err.Error())
		out.writeError(http.StatusBadGateway, "failed to create upstream request")
		return false
	}
	outReq.ContentLength = length
	if length == 0 {
		outReq.Body = http.NoBody
	}
	copyHeaders(outReq.Header, preq.Header)
	removeHopHeaders(outReq.Header)
	outReq.Header.Del("Expect")
	if h := preq.Header.Get("Host"); h != "" && in.proto != model.ProtoHTTP2 {
		outReq.Host = h
	}
	outReq.RequestURI = ""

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
			msg.ResponseInterceptionRequired{FlowID: flow.ID, Flow: flow})
		if dec.Action == "drop" {
			flow.State = model.FlowDropped
			flow.Error = strings.TrimSpace("response dropped " + reason)
			p.finalizeFlow(flow)
			out.writeError(http.StatusBadGateway, "response dropped by intercept")
			return false
		}
		if e := dec.Edited; e != nil {
			if e.StatusCode != 0 {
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
	var outBody io.Reader
	outLen := int64(len(presp.Body))
	switch {
	case presp.Truncated:
		outBody = forwardBody(respHead, true, resp.Body)
		outLen = resp.ContentLength
	case bodyless(preq.Method, presp.StatusCode) && !bodyEdited:
		// Keep the declared length (HEAD mirrors GET's Content-Length).
		outBody = bytes.NewReader(nil)
		outLen = -2
	default:
		outBody = bytes.NewReader(presp.Body)
	}
	if outLen == -2 {
		if err := writeBodyless(out, presp.StatusCode, h); err != nil {
			return false
		}
		return true
	}
	if err := out.writeResponse(presp.StatusCode, h, outBody, outLen); err != nil {
		return false
	}
	return true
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
	return out.writeResponse(status, h, bytes.NewReader(nil), 0)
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
		flow.Scheme, flow.Host = u.Scheme, u.Host
		if p.scope != nil {
			flow.ScopeStatus = p.scope.Status(u)
		}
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
		if err := safeHook(func() error { return h.OnRequest(ctx, fc, preq) }); err != nil {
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
	if preq.URL.Host != "" {
		flow.Host = preq.URL.Host
	}
	flow.AddTag(model.TagModified)
}

// runResponseHooks applies the response hooks; it reports whether the body
// changed.
func (p *Proxy) runResponseHooks(ctx context.Context, flow *model.Flow, preq *Request, presp *Response) bool {
	hooks := p.hooks.Load()
	if hooks == nil || len(hooks.Response) == 0 {
		return false
	}
	before := &Response{StatusCode: presp.StatusCode, Header: presp.Header.Clone(), Body: presp.Body, Truncated: presp.Truncated}
	fc := &FlowContext{ID: flow.ID, Host: flow.Host, Scheme: flow.Scheme, Request: preq}
	for _, h := range hooks.Response {
		snapshot := &Response{StatusCode: presp.StatusCode, Header: presp.Header.Clone(), Body: presp.Body, Truncated: presp.Truncated}
		if err := safeHook(func() error { return h.OnResponse(ctx, fc, presp) }); err != nil {
			*presp = *snapshot
			flow.AddTag(model.TagHookError)
			flow.Notes = strings.TrimSpace(flow.Notes + "\n" + h.Name() + ": " + err.Error())
		}
	}
	if presp.Truncated {
		presp.Body = before.Body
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
