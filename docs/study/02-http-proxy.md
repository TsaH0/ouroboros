# 2. Forward proxying: HTTP and CONNECT

## ELI10

A proxy is a helper who runs errands for you. For an ordinary letter
(plain HTTP), you hand the helper the whole letter with the full address
on it, the helper reads it, delivers it, and brings back the answer.

For a locked box (HTTPS), you say: "please open a phone line to the bank."
The helper dials the bank, says "line connected", and from then on just
holds the two phones together. Normally the helper cannot understand
anything said on the line, because it is in a secret language.

Ouroboros can do both. For locked boxes on your "allowed" list it does
something cleverer (chapter 3); for the rest, it only holds the phones.

## ELI-Fresher

### How a browser talks to a proxy

When a browser is configured to use a proxy, it changes how it sends
requests:

- **Plain HTTP:** it sends the request to the proxy with the **absolute
  URL** in the request line, instead of just the path:

  ```text
  GET http://example.com/page?x=1 HTTP/1.1      ← "absolute-form"
  Host: example.com
  Proxy-Connection: keep-alive
  ```

  The proxy must build its own request to `example.com` and forward it.
- **HTTPS:** the browser must not reveal anything in clear text, so it
  asks the proxy for a raw TCP tunnel with the `CONNECT` method:

  ```text
  CONNECT example.com:443 HTTP/1.1               ← "authority-form"
  Host: example.com:443
  ```

  The proxy dials `example.com:443`, replies
  `HTTP/1.1 200 Connection Established`, and from then on copies bytes in
  both directions. The browser does its TLS handshake *through* the tunnel.

### Hop-by-hop headers

Some headers describe **one connection**, not the message: `Connection`,
`Keep-Alive`, `Proxy-Connection`, `Proxy-Authorization`,
`Proxy-Authenticate`, `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`
(RFC 9110 §7.6.1). A proxy must strip them before forwarding, because the
next hop is a different connection. Ouroboros keeps this list in
`hopHeaders` and deletes them in both directions (`removeHopHeaders`).

### Where Ouroboros's proxy lives

`proxy.Proxy` implements `http.Handler`, so the standard library's
`http.Server` does the hard parts: accepting connections, parsing
requests, keep-alive on the client side, one goroutine per connection.

```go
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
    if r.Method == http.MethodConnect { p.handleConnect(w, r); return }
    p.handleHTTP(w, r)
}
```

### Plain HTTP (`handleHTTP`)

1. Read the whole request body (`io.ReadAll`).
2. Build a `model.Flow` (new ULID, `state = pending`, scope status from the
   scope manager) and send `FlowStarted`.
3. If the intercept service says so, pause (chapter 4).
4. Build the upstream request. If the URL is not absolute (a client that
   talks to the proxy as if it were the server), rebuild it from `Host`.
5. Copy headers, strip hop-by-hop headers, set the body.
6. `RoundTrip` it through a shared `http.Transport` (connection pooling
   upstream: 100 idle connections, 10 per host).
7. Read the whole response, mark `completed`, save and send
   `FlowCompleted` (`finalizeFlow`), then write the response to the client.

Every failure path does the same three things: set `flow.Error`, set
`state = failed`, call `finalizeFlow`, and answer the client with a
sensible status (`502 Bad Gateway` for upstream failures). So a failed
request still appears in History, with the reason.

### HTTPS that is *not* opened (blind tunnel)

If no CA is loaded, or the host is **not in scope**, `handleConnect`
creates a plain tunnel:

```go
destConn, _ := net.DialTimeout("tcp", host, 10*time.Second)
clientConn, _, _ := w.(http.Hijacker).Hijack()
clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
go io.Copy(destConn, clientConn)   // two copies, one per direction
go io.Copy(clientConn, destConn)
wg.Wait()                           // until either side closes
```

History then shows **one** flow per tunnel: the host and the duration,
no request, no response. That is by design: out-of-scope traffic is not
decrypted.

## ELI-Professional

### Hijacking

`http.Hijacker.Hijack()` hands you the raw `net.Conn` and a
`*bufio.ReadWriter`, and tells the HTTP server to forget the connection.
Two subtleties the code handles:

1. **Bytes already buffered.** The server may have read past the end of
   the CONNECT request into the client's TLS ClientHello. Those bytes sit
   in the returned `bufio.Reader`, not on the socket. The MITM path wraps
   the connection in `readBufferedConn` so the TLS server reads the
   buffer first, then the socket (`mitm.go:20–32`). The blind tunnel path
   discards the `bufio.ReadWriter` (`clientConn, _, err := ...Hijack()`),
   which is fine in practice because browsers wait for the `200` before
   sending the ClientHello; a client that pipelines would lose bytes.
2. **You own the response now.** After hijacking you must write the
   status line yourself; `w.WriteHeader` no longer works.

### Response framing (the MITM loop)

Inside a MITM'd connection the proxy is acting as an HTTP/1.1 server by
hand (`http.ReadRequest` / `resp.Write`), so it must frame responses
itself. The upstream response may have come back chunked, or with no
`Content-Length` at all (the server flushed early). Because the body was
fully read, the proxy rewrites:

```go
resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
resp.TransferEncoding = nil
resp.ContentLength = int64(len(respBody))
resp.Header.Del("Transfer-Encoding")
resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
resp.Body = io.NopCloser(bytes.NewReader(respBody))
resp.Write(bw); bw.Flush()
```

`TestHTTPSMITMFramesBufferedResponse` (`internal/proxy/mitm_test.go`) has
an upstream that flushes headers before writing the body (so there is no
`Content-Length`) and asserts the client still receives the exact body
through the MITM. This is the regression test for keep-alive framing: if
the length were wrong, the browser would hang waiting for bytes or
mis-parse the next response on the same connection.

### `DisableCompression: true`

Go's `Transport` normally adds `Accept-Encoding: gzip` itself and
transparently decompresses. A proxy must not: it would change the request
the user is studying, and the stored response would not match what the
browser received. With compression disabled, whatever `Accept-Encoding`
the browser sent is forwarded unchanged and the compressed body is stored
as-is. The UI decompresses gzip only for **display** (`tui/detail.go`
`renderBody`).

### Full buffering: the trade-off

Both bodies are read with `io.ReadAll` before anything is forwarded.

- **Pros:** trivially correct capture; the exact bytes are stored; the
  intercept editor can show and change the whole body; response framing is
  easy.
- **Cons:** memory is O(body size), twice (proxy + stored copy); time to
  first byte for the browser becomes time to *last* byte from the server;
  **Server-Sent Events, long polling and streaming downloads break**; and
  `Upgrade` is a hop-by-hop header that gets stripped, so **WebSockets do
  not work** through the proxy.

The fix is a tee: stream to the client while copying into a capped buffer
for storage (`io.TeeReader` + `io.LimitReader`), and mark the stored body
as truncated past the cap.

### HTTP/2

The upstream transport has `ForceAttemptHTTP2: false` and the MITM TLS
config advertises only `http/1.1` in ALPN (`mitm.go:82`), so browsers
speak HTTP/1.1 to the proxy and the proxy speaks HTTP/1.1 upstream. The
comment above it still says it advertises `h2`; the code does not. (A
small instance of comment drift worth mentioning if asked about code
review.)

### Things a reviewer would flag (and you should know)

| Issue | Where | Consequence |
|---|---|---|
| Listens on `:8080`, i.e. all interfaces, though the README says `127.0.0.1:8080` | `main.go` flag default | Anyone on the LAN can use your proxy (an open proxy) and see your traffic in your History. `--proxy-addr 127.0.0.1:8080` fixes it today. |
| Hop-by-hop list is static | `removeHopHeaders` | Headers *named in* the `Connection` header (`Connection: X-Foo`) should also be removed; they are not. The trailing `if h.Get("Upgrade") != ""` is dead code (it runs after `Upgrade` was deleted and does nothing). |
| Edited `Content-Length` in plain-HTTP intercept | `handleHTTP` | Was a bug (502 on any body-length edit); fixed by building the request from `bytes.NewReader(reqBody)`. Chapter 10, bug 3. |
| `flow.Host` keeps the port for CONNECT (`example.com:443`) | `handleConnect` | Scope matching uses `url.Hostname()` so it works, but anything that compares `Host` strings must strip the port. This caused a real bug (chapter 10, story 1). |
| `p.scope.Evaluate` without a nil check | `proxy.go:277` | `proxy.New(..., nil scope, ...)` with a CA set would panic on the first CONNECT. `main` always passes a scope manager. |
