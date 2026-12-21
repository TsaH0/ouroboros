package repeater

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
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
	client       *http.Client
	noRedirect   *http.Client
	scope        scope.Service
	maxRespBytes int64
	h2           *http.Client
	recorder     atomic.Pointer[Recorder]
	sessions     atomic.Pointer[session.Handler]
}

// NewHTTPService creates a new HTTPService with an optional scope checker.
// If sc is nil, scope enforcement is disabled.
func NewHTTPService(sc scope.Service) *HTTPService {
	tr := &http.Transport{
		MaxIdleConns:          50,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &HTTPService{
		client: &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
		},
		noRedirect: &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		scope:        sc,
		maxRespBytes: DefaultMaxResponseBytes,
		h2: &http.Client{
			Transport: &http.Transport{ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second},
			Timeout:   30 * time.Second,
		},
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
	return s.replay(ctx, flow, edits)
}

func (s *HTTPService) ReplayOverride(ctx context.Context, flow *model.Flow, edits Edits) (*model.Message, error) {
	return s.replay(ctx, flow, edits)
}

func (s *HTTPService) replay(ctx context.Context, flow *model.Flow, edits Edits) (*model.Message, error) {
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
	for k, vals := range srcHeaders {
		if strings.EqualFold(k, "Host") {
			if len(vals) > 0 && vals[0] != "" {
				req.Host = vals[0]
			}
			continue
		}
		if strings.EqualFold(k, "Content-Length") {
			// Let net/http compute the exact length of the edited body.
			continue
		}
		req.Header[k] = append([]string(nil), vals...)
	}
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
	}

	client := s.noRedirect
	if edits.FollowRedirects || client == nil {
		client = s.client
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()

	respBody, _, err := s.readBody(resp.Body)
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

// readBody reads at most the response limit and reports whether r held more.
// The bytes read before an error are returned with it.
func (s *HTTPService) readBody(r io.Reader) (body []byte, truncated bool, err error) {
	limit := s.respLimit()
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
