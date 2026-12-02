package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/scope"
	"github.com/TsaH0/ouroboros/internal/store"
)

// The capture limit bounds what the proxy keeps in memory for the flow record.
// It must never change what goes over the wire: a body larger than the limit
// has to reach the other side whole, not cut off at the limit.

const testCaptureLimit = 16

// largeBodyHandler echoes the length of the request body it received in a
// header and replies with a body far larger than testCaptureLimit. With
// ?chunked=1 the response has no Content-Length.
func largeBodyHandler(respBody string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Received-Len", strconv.Itoa(len(got)))
		w.Header().Set("X-Received-Sum", fmt.Sprintf("%x", got[len(got)-min(len(got), 8):]))
		if r.URL.Query().Get("chunked") == "1" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		} else {
			w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))
			w.WriteHeader(http.StatusOK)
		}
		_, _ = io.WriteString(w, respBody)
	}
}

func checkLargeExchange(t *testing.T, client *http.Client, target, reqBody, respBody string) {
	t.Helper()
	resp, err := client.Post(target, "text/plain", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response from %s: %v", target, err)
	}
	if string(got) != respBody {
		t.Fatalf("%s: client got %d response bytes, want %d", target, len(got), len(respBody))
	}
	if n := resp.Header.Get("X-Received-Len"); n != strconv.Itoa(len(reqBody)) {
		t.Fatalf("%s: upstream received %s request bytes, want %d", target, n, len(reqBody))
	}
	tail := []byte(reqBody)[len(reqBody)-8:]
	if s := resp.Header.Get("X-Received-Sum"); s != fmt.Sprintf("%x", tail) {
		t.Fatalf("%s: upstream request body tail = %s, want %x", target, s, tail)
	}
}

func checkCapturedFlowsBounded(t *testing.T, st store.Store, want int) {
	t.Helper()
	flows, err := st.ListFlows(context.Background())
	if err != nil {
		t.Fatalf("list flows: %v", err)
	}
	completed := 0
	for _, f := range flows {
		if f.State != model.FlowCompleted || f.Request == nil || f.Response == nil {
			continue
		}
		completed++
		if len(f.Request.Body) > testCaptureLimit || len(f.Response.Body) > testCaptureLimit {
			t.Fatalf("captured bodies exceed limit: req=%d resp=%d", len(f.Request.Body), len(f.Response.Body))
		}
	}
	if completed != want {
		t.Fatalf("completed flows = %d, want %d", completed, want)
	}
}

func TestHTTPProxyForwardsBodiesLargerThanCaptureLimit(t *testing.T) {
	reqBody := strings.Repeat("q", 100) + "REQ-TAIL"
	respBody := strings.Repeat("r", 200) + "RESP-TAIL"
	upstream := httptest.NewServer(largeBodyHandler(respBody))
	defer upstream.Close()

	st := store.NewMemoryStore()
	pxy := New(st, nil, nil, nil)
	pxy.maxBodyBytes = testCaptureLimit
	defer pxy.Close()
	proxySrv := httptest.NewServer(pxy)
	defer proxySrv.Close()

	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	checkLargeExchange(t, client, upstream.URL+"/fixed", reqBody, respBody)
	checkLargeExchange(t, client, upstream.URL+"/stream?chunked=1", reqBody, respBody)
	checkCapturedFlowsBounded(t, st, 2)
}

func TestHTTPSMITMForwardsBodiesLargerThanCaptureLimit(t *testing.T) {
	reqBody := strings.Repeat("q", 100) + "REQ-TAIL"
	respBody := strings.Repeat("r", 200) + "RESP-TAIL"
	upstream := httptest.NewTLSServer(largeBodyHandler(respBody))
	defer upstream.Close()

	ca, err := generateCA()
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	st := store.NewMemoryStore()
	sc := scope.NewManager(nil)
	_, _ = sc.AddRule(context.Background(), scope.Rule{
		Kind: scope.RuleKindHost, Pattern: "*", MatchMode: scope.MatchModeWildcard,
		Action: scope.ActionInclude, Enabled: true,
	})
	pxy := New(st, nil, sc, nil)
	pxy.SetCA(ca)
	pxy.transport = upstream.Client().Transport
	pxy.maxBodyBytes = testCaptureLimit
	defer pxy.Close()
	proxySrv := httptest.NewServer(pxy)
	defer proxySrv.Close()

	proxyURL, _ := url.Parse(proxySrv.URL)
	roots := x509.NewCertPool()
	roots.AddCert(ca.X509)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: roots},
		},
		Timeout: 5 * time.Second,
	}

	// Both requests share one keep-alive MITM connection, so a framing error on
	// the first (wrong Content-Length, unread body) would break the second.
	checkLargeExchange(t, client, upstream.URL+"/fixed", reqBody, respBody)
	checkLargeExchange(t, client, upstream.URL+"/stream?chunked=1", reqBody, respBody)
	checkCapturedFlowsBounded(t, st, 2)
}

func TestReadBodyPrefixUnderLimit(t *testing.T) {
	head, truncated, err := readBodyPrefix(bytes.NewReader([]byte("abc")), 5)
	if err != nil || truncated || string(captured(head, truncated, 5)) != "abc" {
		t.Fatalf("readBodyPrefix = %q, %v, %v; want abc, false, nil", head, truncated, err)
	}
}
