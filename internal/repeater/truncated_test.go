package repeater

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
)

func TestOversizedResponseIsMarkedTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exact" {
			io.WriteString(w, strings.Repeat("x", 16))
			return
		}
		io.WriteString(w, strings.Repeat("x", 17))
	}))
	defer srv.Close()
	s := NewHTTPService(nil)
	s.maxRespBytes = 16

	for path, want := range map[string]bool{"/exact": false, "/over": true} {
		res, err := s.Send(context.Background(), nil, Edits{Method: "GET", URL: srv.URL + path}, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Flow.HasTag(model.TagResponseTruncated); got != want || len(res.Response.Body) != 16 {
			t.Errorf("Send %s: truncated=%v len=%d, want %v and 16", path, got, len(res.Response.Body), want)
		}
		target, _ := TargetFromURL(srv.URL)
		raw, err := s.SendRaw(context.Background(), target, []byte("GET "+path+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"), "", false)
		if err != nil {
			t.Fatal(err)
		}
		if got := raw.Flow.HasTag(model.TagResponseTruncated); got != want || len(raw.Response.Body) != 16 {
			t.Errorf("SendRaw %s: truncated=%v len=%d, want %v and 16", path, got, len(raw.Response.Body), want)
		}
	}
}

// A response that breaks off mid-body is still a request that was sent, so it
// belongs in the Logger.
func TestInterruptedResponseIsRecorded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.Read(make([]byte, 4096))
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
		c.Close()
	}()
	s := NewHTTPService(nil)
	var recorded *model.Flow
	s.SetRecorder(func(f *model.Flow) { recorded = f })
	if _, err := s.Send(context.Background(), nil, Edits{Method: "GET", URL: "http://" + ln.Addr().String()}, false, false); err == nil {
		t.Fatal("interrupted body must be an error")
	}
	if recorded == nil || recorded.State != model.FlowFailed || recorded.Error == "" {
		t.Fatalf("recorded = %+v, want a failed flow", recorded)
	}
}
