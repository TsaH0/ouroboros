package repeater

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/proxy"
)

// wsServer accepts WebSocket handshakes and runs serve on each connection.
func wsServer(t *testing.T, serve func(r *http.Request, br *bufio.Reader, w io.Writer)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/refused" {
			http.Error(w, "no entry", http.StatusForbidden)
			return
		}
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		if r.URL.Path == "/liar" {
			accept = "bm90IGl0"
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")
		serve(r, rw.Reader, conn)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func handshakeFlow(target string) *model.Flow {
	return &model.Flow{ID: "PARENT", Protocol: model.ProtoWebSocket, Request: &model.Message{Method: "GET", URL: target, Headers: map[string][]string{
		"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-WebSocket-Key": {"b2xkIGtleSBvbGQga2V5IQ=="}, "sec-websocket-version": {"13"},
		"Sec-Websocket-Extensions": {"permessage-deflate"}, "Sec-WebSocket-Protocol": {"chat"}, "Cookie": {"sid=1"}}}}
}

// wsService returns a service with short waits that collects what it records.
func wsService(t *testing.T) (*HTTPService, func() ([]*model.Flow, []*model.WSMessage)) {
	t.Helper()
	s := NewHTTPService(nil)
	s.wsWait = wsWaits{first: time.Second, quiet: 100 * time.Millisecond, total: 3 * time.Second}
	var mu sync.Mutex
	var flows []*model.Flow
	var frames []*model.WSMessage
	s.SetRecorder(func(f *model.Flow) { mu.Lock(); flows = append(flows, f); mu.Unlock() })
	s.SetFrameRecorder(func(m *model.WSMessage) { mu.Lock(); frames = append(frames, m); mu.Unlock() })
	return s, func() ([]*model.Flow, []*model.WSMessage) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(flows), slices.Clone(frames)
	}
}

func TestWebSocketMessageIsSentOnANewConnection(t *testing.T) {
	var hs http.Header
	pong := make(chan string, 1)
	srv := wsServer(t, func(r *http.Request, br *bufio.Reader, w io.Writer) {
		hs = r.Header.Clone()
		f, err := proxy.ReadFrame(br, 1<<20)
		if err != nil {
			t.Error(err)
			return
		}
		proxy.WriteFrame(w, 9, []byte("p"))
		if p, err := proxy.ReadFrame(br, 1<<20); err == nil && p.Opcode == 10 {
			pong <- string(p.Payload)
		}
		proxy.WriteFrame(w, f.Opcode, []byte(strings.ToUpper(string(f.Payload))))
		proxy.WriteFrame(w, 2, []byte{1, 2})
		proxy.ReadFrame(br, 1<<20) // the closing frame
	})
	s, recorded := wsService(t)
	res, err := s.SendWebSocket(context.Background(), handshakeFlow(srv.URL+"/ws"), 1, []byte("edited"), false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Replies != 2 {
		t.Errorf("%d replies, want 2 (a ping is not one)", res.Replies)
	}
	if hs.Get("Cookie") != "sid=1" || hs.Get("Sec-WebSocket-Protocol") != "chat" || len(hs.Values("Sec-WebSocket-Version")) != 1 {
		t.Errorf("handshake headers: %v", hs)
	}
	if k := hs.Values("Sec-WebSocket-Key"); len(k) != 1 || k[0] == "b2xkIGtleSBvbGQga2V5IQ==" || hs.Get("Sec-WebSocket-Extensions") != "" {
		t.Errorf("key %v, extensions %q", k, hs.Get("Sec-WebSocket-Extensions"))
	}
	select {
	case p := <-pong:
		if p != "p" {
			t.Errorf("pong %q", p)
		}
	default:
		t.Error("the ping was not answered")
	}
	flows, frames := recorded()
	if len(flows) != 1 {
		t.Fatalf("%d flows recorded", len(flows))
	}
	f := flows[0]
	if f != res.Flow || f.ParentFlowID != "PARENT" || f.Protocol != model.ProtoWebSocket || f.Source != model.SourceRepeater ||
		f.State != model.FlowCompleted || f.Response.StatusCode != 101 {
		t.Errorf("flow %+v", f)
	}
	var got []string
	for _, m := range frames {
		if m.ConnID != f.ID || m.ID == "" || m.Host != f.Host {
			t.Errorf("frame not tied to its connection: %+v", m)
		}
		got = append(got, string(m.Direction)[:6]+" "+m.OpcodeName())
	}
	want := []string{"client text", "server ping", "client pong", "server text", "server binary", "client close"}
	if !slices.Equal(got, want) {
		t.Errorf("frames %v, want %v", got, want)
	}
	if string(frames[0].Payload) != "edited" || string(frames[3].Payload) != "EDITED" {
		t.Errorf("payloads %q, %q", frames[0].Payload, frames[3].Payload)
	}
}

func TestWebSocketSendIsScopeChecked(t *testing.T) {
	hits := 0
	srv := wsServer(t, func(*http.Request, *bufio.Reader, io.Writer) { hits++ })
	s, recorded := wsService(t)
	s.scope = hostOnlyScope("elsewhere.test")
	if _, err := s.SendWebSocket(context.Background(), handshakeFlow(srv.URL), 1, []byte("x"), false); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err = %v", err)
	}
	if flows, _ := recorded(); hits != 0 || len(flows) != 0 {
		t.Fatal("an out-of-scope server was contacted")
	}
	if _, err := s.SendWebSocket(context.Background(), handshakeFlow(srv.URL), 1, []byte("x"), true); err != nil {
		t.Fatalf("override: %v", err)
	}
}

func TestWebSocketHandshakeFailuresAreRecorded(t *testing.T) {
	srv := wsServer(t, func(*http.Request, *bufio.Reader, io.Writer) {})
	for path, want := range map[string]string{"/refused": "403", "/liar": "Sec-WebSocket-Accept"} {
		s, recorded := wsService(t)
		_, err := s.SendWebSocket(context.Background(), handshakeFlow(srv.URL+path), 1, []byte("x"), false)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", path, err)
		}
		flows, frames := recorded()
		if len(flows) != 1 || flows[0].State != model.FlowFailed || flows[0].Response == nil || len(frames) != 0 {
			t.Errorf("%s: flows %+v, %d frames", path, flows, len(frames))
		}
	}
}

// A server that never stops talking, or never answers, must not hold the send.
func TestWebSocketSendEnds(t *testing.T) {
	chatty := wsServer(t, func(_ *http.Request, _ *bufio.Reader, w io.Writer) {
		for proxy.WriteFrame(w, 1, []byte("tick")) == nil {
			time.Sleep(time.Millisecond)
		}
	})
	silent := wsServer(t, func(_ *http.Request, br *bufio.Reader, _ io.Writer) { io.Copy(io.Discard, br) })
	s, _ := wsService(t)
	s.wsWait = wsWaits{first: 200 * time.Millisecond, quiet: 100 * time.Millisecond, total: 400 * time.Millisecond}
	for name, srv := range map[string]*httptest.Server{"chatty": chatty, "silent": silent} {
		start := time.Now()
		res, err := s.SendWebSocket(context.Background(), handshakeFlow(srv.URL), 1, []byte("x"), false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s took %s", name, d)
		}
		if (res.Replies > 0) != (name == "chatty") || res.Replies > maxWSReplies {
			t.Errorf("%s: %d replies", name, res.Replies)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	s.wsWait = wsWaits{first: time.Minute, quiet: time.Minute, total: time.Minute}
	start := time.Now()
	if _, err := s.SendWebSocket(ctx, handshakeFlow(silent.URL), 1, []byte("x"), false); err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("cancel: err %v after %s", err, time.Since(start))
	}
}
