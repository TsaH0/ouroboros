package proxy

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"reflect"
)

// Request is the mutable form of a client request as it travels through the
// pipeline. Hooks edit it in place.
//
// When Truncated is true the body was longer than the capture limit: Body
// holds only the captured prefix and the rest is streamed straight to the
// upstream, so edits to Body are ignored for that request.
type Request struct {
	Method    string
	URL       *url.URL
	Header    http.Header
	Body      []byte
	Truncated bool
}

// Response is the mutable form of an upstream response. Truncated has the
// same meaning as for Request.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	Truncated  bool
}

// RequestHook rewrites requests before the intercept gate: Match & Replace,
// extensions and session-handling macros are request hooks. A hook error is
// recorded on the flow and the request continues unchanged by that hook.
type RequestHook interface {
	Name() string
	OnRequest(ctx context.Context, f *FlowContext, r *Request) error
}

// ResponseHook rewrites responses before the response intercept gate.
type ResponseHook interface {
	Name() string
	OnResponse(ctx context.Context, f *FlowContext, r *Response) error
}

// FlowContext is the read-only view of the flow a hook runs for.
type FlowContext struct {
	ID     string
	Host   string
	Scheme string
	// Request is the request as finally sent (set for response hooks).
	Request *Request
}

// Hooks is an ordered pipeline configuration. Replace it atomically with
// Proxy.SetHooks; a Hooks value must not be mutated once installed.
type Hooks struct {
	Request  []RequestHook
	Response []ResponseHook
}

func cloneRequest(r *Request) *Request {
	c := *r
	u := *r.URL
	c.URL = &u
	c.Header = r.Header.Clone()
	return &c
}

func requestChanged(a, b *Request) bool {
	return a.Method != b.Method || a.URL.String() != b.URL.String() ||
		!reflect.DeepEqual(a.Header, b.Header) || !bytes.Equal(a.Body, b.Body)
}

func responseChanged(a, b *Response) bool {
	return a.StatusCode != b.StatusCode || !reflect.DeepEqual(a.Header, b.Header) || !bytes.Equal(a.Body, b.Body)
}
