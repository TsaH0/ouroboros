package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/msg"
)

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

func isWebSocketUpgrade(r *http.Request) bool {
	return headerHasToken(r.Header, "Connection", "upgrade") && strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// relayWebSocket runs a WebSocket handshake through the request hooks and the
// intercept gate, forwards it upstream and, once it is accepted, relays frames in both directions, recording each one as a
// WSMessage. The permessage-deflate extension is not offered upstream so
// recorded payloads are readable (Burp does the same).
func (p *Proxy) relayWebSocket(in *inbound, client net.Conn, clientR *bufio.Reader) {
	start := time.Now()
	r := in.req
	target := in.targetURL()
	reqMsg := &model.Message{
		Method: r.Method, URL: target.String(), HTTPVersion: formatHTTPVersion(r.ProtoMajor, r.ProtoMinor),
		Headers: in.headers(target), Raw: append([]byte(nil), in.rawHead...),
	}
	if len(reqMsg.Raw) == 0 {
		reqMsg.Raw = nil
	}
	flow := &model.Flow{
		ID: NewID(), StartTime: start, ClientAddr: in.clientAddr, Scheme: in.scheme, Host: target.Host,
		Request: reqMsg, State: model.FlowPending, Source: model.SourceProxy, Protocol: model.ProtoWebSocket, TLS: in.tls,
	}
	if p.scope != nil {
		flow.ScopeStatus = p.scope.Status(target)
	}
	p.publish(msg.FlowStarted{Flow: flow.Snapshot()})

	out := &h1Sink{bw: bufio.NewWriter(client), method: r.Method}
	preq := &Request{Method: r.Method, URL: target, Header: in.headers(target)}
	p.runRequestHooks(in.ctx, flow, preq)
	if !p.holdRequest(in.ctx, flow, preq, out) {
		return
	}

	ctx, cancel := context.WithCancel(in.ctx)
	defer cancel()
	stopCancel := context.AfterFunc(p.closing, cancel)
	defer stopCancel()
	outReq, err := http.NewRequestWithContext(ctx, preq.Method, preq.URL.String(), bytes.NewReader(preq.Body))
	if err != nil {
		p.failFlow(flow, err.Error())
		out.writeError(http.StatusBadGateway, "bad websocket target")
		return
	}
	upstreamHeaders(outReq, preq.Header)
	outReq.Header.Del("Sec-WebSocket-Extensions")
	outReq.Header.Set("Connection", "Upgrade")
	outReq.Header.Set("Upgrade", "websocket")

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		p.failFlow(flow, err.Error())
		out.writeError(http.StatusBadGateway, "upstream websocket handshake failed")
		return
	}
	flow.Response = &model.Message{StatusCode: resp.StatusCode, HTTPVersion: formatHTTPVersion(resp.ProtoMajor, resp.ProtoMinor),
		Headers: cloneHeaders(resp.Header)}
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != http.StatusSwitchingProtocols || !ok {
		// The server refused the upgrade: pass its answer on unchanged.
		defer resp.Body.Close()
		head, truncated, err := readBodyPrefix(resp.Body, p.bodyLimit())
		if err != nil {
			p.failFlow(flow, err.Error())
			out.writeError(http.StatusBadGateway, "failed to read upstream response")
			return
		}
		flow.Response.Body = captured(head, truncated, p.bodyLimit())
		length := int64(len(head))
		if truncated {
			flow.AddTag(model.TagResponseTruncated)
			length = resp.ContentLength
		}
		flow.State = model.FlowCompleted
		p.finalizeFlow(flow)
		removeHopHeaders(resp.Header)
		_ = out.writeResponse(&reply{
			status: resp.StatusCode, header: resp.Header, body: forwardBody(head, truncated, resp.Body), length: length})
		return
	}
	defer upstream.Close()

	var b strings.Builder
	b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	_ = resp.Header.Write(&b)
	b.WriteString("\r\n")
	if _, err := io.WriteString(client, b.String()); err != nil {
		p.failFlow(flow, err.Error())
		return
	}
	flow.State = model.FlowCompleted
	flow.Duration = time.Since(start)
	p.finalizeFlow(flow)

	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = upstream.Close()
			_ = client.Close()
		})
	}
	stop := context.AfterFunc(p.closing, closeBoth)
	defer stop()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer closeBoth()
		p.pumpFrames(clientR, upstream, flow, model.WSClientToServer)
	}()
	go func() {
		defer wg.Done()
		defer closeBoth()
		p.pumpFrames(upstream, client, flow, model.WSServerToClient)
	}()
	wg.Wait()
}

// pumpFrames copies frames from src to dst byte-for-byte while recording
// each frame's (unmasked) payload, capped at maxWSCapture bytes.
func (p *Proxy) pumpFrames(src io.Reader, dst io.Writer, flow *model.Flow, dir model.WSDirection) {
	for {
		frame, err := copyFrame(src, dst, p.maxWSCapture)
		if err != nil {
			return
		}
		m := &model.WSMessage{
			ID: NewID(), ConnID: flow.ID, Host: flow.Host, Direction: dir,
			Opcode: frame.opcode, Payload: frame.payload, Truncated: frame.truncated, Time: time.Now(),
		}
		if err := p.store.SaveWSMessage(context.Background(), m); err != nil {
			p.logf("proxy: websocket frame on %s was not saved: %v", flow.ID, err)
		}
		// Relaying continues after a close frame: the peer answers with its own.
		p.publish(msg.WSFrame{Msg: m})
	}
}

type wsFrame struct {
	fin       bool
	opcode    int
	payload   []byte
	truncated bool
}

// maxWSFrame bounds a single frame's declared length (sanity limit).
const maxWSFrame = 1 << 40

// copyFrame reads one RFC 6455 frame from src, writes it unchanged to dst
// and returns its header fields plus up to capture bytes of unmasked payload.
func copyFrame(src io.Reader, dst io.Writer, capture int) (*wsFrame, error) {
	hdr := make([]byte, 2, 14)
	if _, err := io.ReadFull(src, hdr); err != nil {
		return nil, err
	}
	f := &wsFrame{fin: hdr[0]&0x80 != 0, opcode: int(hdr[0] & 0x0f)}
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(src, ext); err != nil {
			return nil, err
		}
		hdr = append(hdr, ext...)
		length = uint64(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(src, ext); err != nil {
			return nil, err
		}
		hdr = append(hdr, ext...)
		length = binary.BigEndian.Uint64(ext)
	}
	if length > maxWSFrame {
		return nil, fmt.Errorf("websocket frame too large: %d", length)
	}
	var key []byte
	if masked {
		key = make([]byte, 4)
		if _, err := io.ReadFull(src, key); err != nil {
			return nil, err
		}
		hdr = append(hdr, key...)
	}
	if _, err := dst.Write(hdr); err != nil {
		return nil, err
	}
	keep := length
	if keep > uint64(capture) {
		keep = uint64(capture)
		f.truncated = true
	}
	buf := make([]byte, keep)
	if _, err := io.ReadFull(src, buf); err != nil {
		return nil, err
	}
	if _, err := dst.Write(buf); err != nil {
		return nil, err
	}
	if rest := int64(length - keep); rest > 0 {
		if _, err := io.CopyN(dst, src, rest); err != nil {
			return nil, err
		}
	}
	if masked {
		for i := range buf {
			buf[i] ^= key[i%4]
		}
	}
	f.payload = buf
	return f, nil
}

// Frame is a WebSocket frame. Payload is unmasked, and Truncated says that the
// frame was longer than the capture limit.
type Frame struct {
	Opcode    int
	Payload   []byte
	Truncated bool
}

// ReadFrame reads one frame, keeping at most capture bytes of its payload.
func ReadFrame(r io.Reader, capture int) (Frame, error) {
	f, err := copyFrame(r, io.Discard, capture)
	if err != nil {
		return Frame{}, err
	}
	return Frame{Opcode: f.opcode, Payload: f.payload, Truncated: f.truncated}, nil
}

// WriteFrame writes a complete message as one frame, masked as frames from a
// client must be.
func WriteFrame(w io.Writer, opcode int, payload []byte) error {
	buf := make([]byte, 0, 14+len(payload))
	buf = append(buf, 0x80|byte(opcode&0x0f))
	switch n := len(payload); {
	case n < 126:
		buf = append(buf, 0x80|byte(n))
	case n < 1<<16:
		buf = binary.BigEndian.AppendUint16(append(buf, 0x80|126), uint16(n))
	default:
		buf = binary.BigEndian.AppendUint64(append(buf, 0x80|127), uint64(n))
	}
	var key [4]byte
	_, _ = rand.Read(key[:]) // never fails
	buf = append(buf, key[:]...)
	for i, b := range payload {
		buf = append(buf, b^key[i%4])
	}
	_, err := w.Write(buf)
	return err
}
