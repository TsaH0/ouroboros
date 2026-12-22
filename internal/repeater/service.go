package repeater

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/session"
)

// DefaultMaxResponseBytes caps buffered replay responses to avoid OOM.
const DefaultMaxResponseBytes = 10 << 20 // 10 MiB

// ErrOutOfScope is returned when the target URL is not in scope.
var ErrOutOfScope = errors.New("target is out of scope")

// Edits holds user-modified fields for replaying a request.
type Edits struct {
	Method          string
	URL             string
	Headers         map[string][]string
	Body            []byte
	FollowRedirects bool
}

// Service replays captured flows with optional modifications.
type Service interface {
	Replay(ctx context.Context, flow *model.Flow, edits Edits) (*model.Message, error)
	ReplayOverride(ctx context.Context, flow *model.Flow, edits Edits) (*model.Message, error)
}

// HTTPService is the concrete implementation using net/http.
type HTTPService struct {
	client       *http.Client // HTTP/1.1
	h2           *http.Client
	scope        scope.Service
	maxRespBytes int64
	upstream     atomic.Pointer[ProxyFunc]
	recorder     atomic.Pointer[Recorder]
	frames       atomic.Pointer[FrameRecorder]
	sessions     atomic.Pointer[session.Handler]
	wsWait       wsWaits
}

// NewHTTPService creates a new HTTPService with an optional scope checker.
// If sc is nil, scope enforcement is disabled.
func NewHTTPService(sc scope.Service) *HTTPService {
	s := &HTTPService{scope: sc, maxRespBytes: DefaultMaxResponseBytes, wsWait: defaultWSWaits}
	s.client = &http.Client{Transport: s.newTransport(false), Timeout: 30 * time.Second}
	s.h2 = &http.Client{Transport: s.newTransport(true), Timeout: 30 * time.Second}
	return s
}

// newTransport returns a transport that speaks HTTP/1.1, or HTTP/2 where the
// server offers it, and leaves responses as they were sent.
func (s *HTTPService) newTransport(h2 bool) *http.Transport {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(h2)
	return &http.Transport{
		Proxy:                 s.upstreamProxy,
		Protocols:             protocols,
		DisableCompression:    true,
		MaxIdleConns:          50,
		MaxIdleConnsPerHost:   32, // as many as the fuzzer has workers
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
}

// WrapTransports replaces the transports with what wrap makes of them, e.g. to
// apply TLS settings. Call it once, before the first send.
func (s *HTTPService) WrapTransports(wrap func(*http.Transport) http.RoundTripper) {
	for _, c := range []*http.Client{s.client, s.h2} {
		if tr, ok := c.Transport.(*http.Transport); ok {
			c.Transport = wrap(tr)
		}
	}
}

// ProxyFunc selects the proxy for a request, as http.Transport.Proxy does.
type ProxyFunc func(*http.Request) (*url.URL, error)

// SetUpstreamProxy routes every send through the proxy f selects.
func (s *HTTPService) SetUpstreamProxy(f ProxyFunc) { s.upstream.Store(&f) }

func (s *HTTPService) upstreamProxy(r *http.Request) (*url.URL, error) {
	if f := s.upstream.Load(); f != nil {
		return (*f)(r)
	}
	return nil, nil
}

// maxRedirects is where a redirect chain is taken for a loop.
const maxRedirects = 10

// scopeCheck returns the check a send applies to every URL it requests.
func (s *HTTPService) scopeCheck(override bool) func(*url.URL) bool {
	return func(u *url.URL) bool {
		return override || s.scope == nil || s.scope.Status(u) == model.ScopeInScope
	}
}

// do sends req. Redirects are followed only when asked to, and only to URLs
// that allowed accepts; otherwise the response is the redirect itself and note
// says why it was not followed.
func (s *HTTPService) do(req *http.Request, http2, follow bool, allowed func(*url.URL) bool) (resp *http.Response, note string, err error) {
	client := *s.client
	if http2 {
		client = *s.h2
		for _, h := range []string{"Connection", "Keep-Alive", "Upgrade"} {
			req.Header.Del(h) // not allowed in HTTP/2
		}
	}
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		switch {
		case !follow:
			return http.ErrUseLastResponse
		case len(via) >= maxRedirects:
			note = fmt.Sprintf("stopped after %d redirects", maxRedirects)
			return http.ErrUseLastResponse
		case !allowed(next.URL):
			note = "redirect not followed, out of scope: " + next.URL.String()
			return http.ErrUseLastResponse
		}
		return nil
	}
	resp, err = client.Do(req)
	return resp, note, err
}

// setHeaders copies the headers as written onto req. Those meant for a proxy
// are left out: they were captured on the way to this one and may hold its
// credentials.
func setHeaders(req *http.Request, headers map[string][]string) {
	req.Header["User-Agent"] = []string{""} // keeps net/http from adding its own
	for k, vals := range headers {
		switch http.CanonicalHeaderKey(k) {
		case "Host":
			if len(vals) > 0 && vals[0] != "" {
				req.Host = vals[0]
			}
		case "Content-Length": // net/http computes it from the edited body
		case "Proxy-Connection", "Proxy-Authorization":
		case "User-Agent":
			req.Header["User-Agent"] = append([]string(nil), vals...)
		default:
			req.Header[k] = append([]string(nil), vals...)
		}
	}
}

func (s *HTTPService) Replay(ctx context.Context, flow *model.Flow, edits Edits) (*model.Message, error) {
	if s.scope != nil {
		target := edits.URL
		if target == "" && flow != nil && flow.Request != nil {
			target = flow.Request.URL
		}
		if u, err := url.Parse(target); err == nil {
			if st := s.scope.Status(u); st != model.ScopeInScope {
				return nil, ErrOutOfScope
			}
		}
	}
	return s.replay(ctx, flow, edits, false)
}

func (s *HTTPService) ReplayOverride(ctx context.Context, flow *model.Flow, edits Edits) (*model.Message, error) {
	return s.replay(ctx, flow, edits, true)
}

func (s *HTTPService) replay(ctx context.Context, flow *model.Flow, edits Edits, override bool) (*model.Message, error) {
	method := edits.Method
	if method == "" && flow != nil && flow.Request != nil {
		method = flow.Request.Method
	}

	urlStr := edits.URL
	if urlStr == "" && flow != nil && flow.Request != nil {
		urlStr = flow.Request.URL
	}

	body := edits.Body
	if body == nil && flow != nil && flow.Request != nil {
		body = flow.Request.Body
	}

	req, err := http.NewRequestWithContext(ctx, method, urlStr, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	// Inherit original headers when edits.Headers is nil; clone slices so we
	// never alias caller or flow maps.
	srcHeaders := edits.Headers
	if srcHeaders == nil && flow != nil && flow.Request != nil {
		srcHeaders = flow.Request.Headers
	}
	setHeaders(req, srcHeaders)
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
	}

	resp, _, err := s.do(req, false, edits.FollowRedirects, s.scopeCheck(override))
	if err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()

	respBody, _, err := readBody(resp.Body, s.respLimit())
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}

	return &model.Message{
		StatusCode:  resp.StatusCode,
		HTTPVersion: formatHTTPVersion(resp.ProtoMajor, resp.ProtoMinor),
		Headers:     cloneHeaders(resp.Header),
		Body:        respBody,
	}, nil
}

func (s *HTTPService) respLimit() int64 {
	if s.maxRespBytes > 0 {
		return s.maxRespBytes
	}
	return DefaultMaxResponseBytes
}

// readBody reads at most limit bytes and reports whether r held more. The bytes
// read before an error are returned with it.
func readBody(r io.Reader, limit int64) (body []byte, truncated bool, err error) {
	body, err = io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(body)) > limit {
		return body[:limit], true, err
	}
	return body, false, err
}

func formatHTTPVersion(major, minor int) string {
	if major == 1 {
		if minor == 0 {
			return "HTTP/1.0"
		}
		return "HTTP/1.1"
	}
	if major == 2 {
		return "HTTP/2"
	}
	return fmt.Sprintf("HTTP/%d.%d", major, minor)
}

func cloneHeaders(h http.Header) map[string][]string {
	if h == nil {
		return nil
	}
	m := make(map[string][]string, len(h))
	for k, v := range h {
		m[k] = append([]string(nil), v...)
	}
	return m
}
