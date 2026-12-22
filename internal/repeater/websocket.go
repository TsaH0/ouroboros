package repeater

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/proxy"
)

// FrameRecorder receives every WebSocket frame the Repeater sends or receives.
type FrameRecorder func(*model.WSMessage)

// SetFrameRecorder installs the frame recorder (nil disables recording).
func (s *HTTPService) SetFrameRecorder(r FrameRecorder) {
	if r == nil {
		s.frames.Store(nil)
		return
	}
	s.frames.Store(&r)
}

// WSResult is a WebSocket message that was sent.
type WSResult struct {
	Flow    *model.Flow // the handshake of the new connection
	Replies int         // text and binary frames received
}

// wsWaits says how long to listen after sending. A WebSocket reply is not
// marked as one, so listening ends when the server falls silent.
type wsWaits struct {
	first time.Duration // for the first frame
	quiet time.Duration // after a frame
	total time.Duration
}

var defaultWSWaits = wsWaits{first: 5 * time.Second, quiet: time.Second, total: 10 * time.Second}

const (
	maxWSReplies = 200
	maxWSReply   = 1 << 20 // bytes kept of one frame, as in the proxy
)

// WebSocket opcodes (RFC 6455 §5.2).
const (
	opText   = 1
	opBinary = 2
	opClose  = 8
	opPing   = 9
	opPong   = 10
)

// SendWebSocket opens a new connection with the handshake of a captured one,
// sends one message and records what the server answers. Scope is enforced
// unless override is set. The connection starts afresh: messages the original
// one exchanged earlier, such as a login, are not repeated.
func (s *HTTPService) SendWebSocket(ctx context.Context, handshake *model.Flow, opcode int, payload []byte, override bool) (*WSResult, error) {
	if handshake == nil || handshake.Request == nil {
		return nil, errors.New("the handshake of this connection is not stored")
	}
	if opcode != opText && opcode != opBinary {
		return nil, errors.New("only text and binary messages can be sent")
	}
	u, err := url.Parse(handshake.Request.URL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad URL %q", handshake.Request.URL)
	}
	if !s.scopeCheck(override)(u) {
		return nil, ErrOutOfScope
	}
	conn, flow, err := s.openWebSocket(ctx, handshake, u)
	if flow != nil {
		s.record(flow) // before its frames
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// Closing is the only way to interrupt a read or write on an upgraded
	// connection.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	save := func(dir model.WSDirection, f proxy.Frame) {
		if r := s.frames.Load(); r != nil {
			(*r)(&model.WSMessage{ID: newID(), ConnID: flow.ID, Host: flow.Host, Direction: dir,
				Opcode: f.Opcode, Payload: f.Payload, Truncated: f.Truncated, Time: time.Now()})
		}
	}
	send := func(op int, b []byte) error {
		if err := proxy.WriteFrame(conn, op, b); err != nil {
			return err
		}
		save(model.WSClientToServer, proxy.Frame{Opcode: op, Payload: b})
		return nil
	}
	if err := send(opcode, payload); err != nil {
		return nil, fmt.Errorf("send message: %w", err)
	}

	frames := make(chan proxy.Frame)
	done := make(chan struct{})
	defer close(done)
	go func() {
		defer close(frames)
		for {
			f, err := proxy.ReadFrame(conn, maxWSReply)
			if err != nil {
				return // closed by the server, or by this function returning
			}
			select {
			case frames <- f:
			case <-done:
				return
			}
		}
	}()
	res := &WSResult{Flow: flow}
	total := time.NewTimer(s.wsWait.total)
	defer total.Stop()
	silence := time.NewTimer(s.wsWait.first)
	defer silence.Stop()
	for res.Replies < maxWSReplies {
		select {
		case f, ok := <-frames:
			if !ok {
				return res, ctx.Err()
			}
			save(model.WSServerToClient, f)
			switch f.Opcode {
			case opPing:
				if err := send(opPong, f.Payload); err != nil {
					return res, ctx.Err()
				}
				continue // keep-alives do not count as an answer
			case opPong:
				continue
			case opClose:
				_ = send(opClose, f.Payload)
				return res, nil
			case opText, opBinary:
				res.Replies++
			}
			silence.Reset(s.wsWait.quiet)
			continue
		case <-silence.C:
		case <-total.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		break
	}
	_ = send(opClose, []byte{0x03, 0xe8}) // 1000, normal closure
	return res, nil
}

// openWebSocket performs the handshake. The returned flow records it and is set
// even when the server refused.
func (s *HTTPService) openWebSocket(ctx context.Context, parent *model.Flow, u *url.URL) (io.ReadWriteCloser, *model.Flow, error) {
	target := *u
	switch target.Scheme {
	case "ws":
		target.Scheme = "http"
	case "wss":
		target.Scheme = "https"
	}
	preq := &proxy.Request{Method: http.MethodGet, URL: &target, Header: http.Header{}}
	for k, v := range parent.Request.Headers {
		switch strings.ToLower(k) {
		case "connection", "upgrade", "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions":
			continue // belong to the old connection, or are set below
		}
		preq.Header[k] = append([]string(nil), v...)
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:]) // never fails
	key := base64.StdEncoding.EncodeToString(nonce[:])
	preq.Header["Connection"] = []string{"Upgrade"}
	preq.Header["Upgrade"] = []string{"websocket"}
	preq.Header["Sec-WebSocket-Version"] = []string{"13"}
	preq.Header["Sec-WebSocket-Key"] = []string{key}

	flow := &model.Flow{ID: newID(), ParentFlowID: parent.ID, StartTime: time.Now(), Scheme: target.Scheme, Host: target.Host,
		Source: model.SourceRepeater, Protocol: model.ProtoWebSocket, State: model.FlowPending}
	if s.scope != nil {
		flow.ScopeStatus = s.scope.Status(u)
	}
	if h := s.sessions.Load(); h != nil {
		if err := h.Apply(ctx, preq); err != nil {
			flow.Notes = "session handling: " + err.Error()
		}
	}
	flow.Request = &model.Message{Method: preq.Method, URL: preq.URL.String(), HTTPVersion: "HTTP/1.1", Headers: cloneHeaders(preq.Header)}
	fail := func(err error) (io.ReadWriteCloser, *model.Flow, error) {
		flow.State, flow.Error, flow.Duration = model.FlowFailed, err.Error(), time.Since(flow.StartTime)
		return nil, flow, err
	}
	req, err := http.NewRequestWithContext(ctx, preq.Method, preq.URL.String(), nil)
	if err != nil {
		return fail(fmt.Errorf("create handshake: %w", err))
	}
	setHeaders(req, preq.Header)
	// Not through http.Client: its timeout would cover the open connection.
	resp, err := s.client.Transport.RoundTrip(req)
	if err != nil {
		return fail(fmt.Errorf("websocket handshake: %w", err))
	}
	flow.Response = &model.Message{StatusCode: resp.StatusCode, HTTPVersion: formatHTTPVersion(resp.ProtoMajor, resp.ProtoMinor), Headers: cloneHeaders(resp.Header)}
	conn, ok := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != http.StatusSwitchingProtocols || !ok {
		defer resp.Body.Close()
		body, truncated, _ := readBody(resp.Body, s.respLimit())
		flow.Response.Body = body
		if truncated {
			flow.AddTag(model.TagResponseTruncated)
		}
		return fail(fmt.Errorf("the server refused the websocket: %s", resp.Status))
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) // RFC 6455 §1.3
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != base64.StdEncoding.EncodeToString(sum[:]) {
		conn.Close()
		return fail(fmt.Errorf("the server is not speaking websocket: wrong Sec-WebSocket-Accept %q", got))
	}
	flow.State, flow.Duration = model.FlowCompleted, time.Since(flow.StartTime)
	return conn, flow, nil
}
