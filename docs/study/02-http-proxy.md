# 2. Forward proxying: HTTP and CONNECT

## Easy

A proxy is a helper who runs errands for you. With an ordinary letter (plain
HTTP), you hand over the whole letter. The helper can read it, delivers it,
and brings back the answer.

With a locked box (HTTPS), you say: "please open a phone line to the bank."
The helper dials, says "connected", and holds the two phones together. The
conversation is in a secret language the helper doesn't understand.

Ouroboros does both. For hosts on your "allowed" list it does something
cleverer with the phone call (chapter 3). For all others it only holds the
phones.

## Medium

### How a browser talks to a proxy

**Plain HTTP.** The browser puts the whole URL in the request line instead of
only the path. This is called *absolute-form*:

```text
GET http://example.com/page?x=1 HTTP/1.1
Host: example.com
```

The proxy builds its own request to `example.com` and passes the answer back.

**HTTPS.** The browser must not reveal the content, so it asks for a tunnel:

```text
CONNECT example.com:443 HTTP/1.1
Host: example.com:443
```

The proxy answers `HTTP/1.1 200 Connection Established`. From then on, the
browser speaks TLS through the connection.

### Hop-by-hop headers

Some headers describe **one connection**, not the message: `Connection`,
`Keep-Alive`, `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade` and the
`Proxy-*` headers. The next hop is a different connection, so a proxy must
remove them (RFC 9110 §7.6.1). The same goes for any header *named in*
`Connection`: with `Connection: X-Foo`, `X-Foo` goes too. See
`removeHopHeaders`.

### One pipeline for every request

Requests arrive in different ways: plain HTTP, HTTP/1.1 inside TLS, or HTTP/2
inside TLS. All of them run through one function, `exchange()` in
`internal/proxy/exchange.go`:

```text
read the body (keep ≤ 10 MiB) → request hooks → pause?
  → send upstream
  → response hooks → pause? → record → answer the client
```

What differs per transport is hidden behind two small types:

- `inbound` describes the request: scheme, host, protocol, and the exact bytes
  of the request head where they are known.
- `sink` writes the answer. `writerSink` uses an `http.ResponseWriter` (plain
  HTTP and HTTP/2). `h1Sink` writes HTTP/1.1 to a raw connection.

Earlier versions had one copy of this logic for HTTP and another for HTTPS.
The copies drifted apart, and a fix in one did not reach the other (chapter
10, bug 3). That is the reason for a single pipeline.

If anything fails, the flow is saved with its error, and the client gets a
fitting status:

| What happened | Client gets |
|---|---|
| Upstream unreachable or invalid | 502 |
| You dropped the request | 403 |
| You dropped the response | 502 |
| A paused request timed out | 504 |
| An edited request would leave the scope | 403 |
| The proxy was asked to proxy to itself | 508 |

### The blind tunnel

If the host is not in scope, is on the pass-through list, or there is no CA,
`handleConnect` only copies bytes:

```go
go func() { io.Copy(destConn, clientConn); closeWriteOrClose(destConn) }()
go func() { io.Copy(clientConn, destConn); closeWriteOrClose(clientConn) }()
```

When one side has finished sending, `closeWriteOrClose` closes only that
direction (a *half-close*). Without it, both sides could wait for each other
forever, leaking two goroutines and two sockets per tunnel.

History shows one row per tunnel, with the host and duration but no content.

## In depth

### Hijacking

`Hijack()` takes the raw TCP connection away from `net/http`. Two things to
remember:

1. **Some bytes may already be buffered.** The server may have read the start
   of the TLS handshake along with the CONNECT request. Both paths handle
   this: `readBufferedConn` reads the buffer first, and the blind tunnel sends
   the buffered bytes on before it starts copying.
2. **You now speak the protocol yourself**, including the status line. And
   `Server.Shutdown` no longer waits for this connection.

### Keep a part, deliver everything

Three helpers separate what is recorded from what is sent:

```go
head, truncated, err := readBodyPrefix(body, limit) // reads at most limit+1 bytes
captured(head, truncated, limit)                    // ≤ limit bytes, for the record
forwardBody(head, truncated, body)                  // head plus the unread rest, for the wire
```

Reading one byte more than the limit shows whether there *is* more.
`forwardBody` is an `io.MultiReader`: first the bytes already read, then the
rest straight from the socket.

The first version of this limit used the shortened copy for both purposes. Uploads
over 10 MiB reached the server cut off (chapter 10, round 3). The lesson: **a
limit on what you observe must never become a limit on what you deliver.**

A shortened capture is tagged on the flow, and the detail view says so.

### Framing: telling the client where the body ends

On a keep-alive connection, the client must know exactly where one response
ends and the next begins. Inside TLS, Ouroboros is the HTTP/1.1 server and has
to get this right itself:

- Whole body in hand: send its exact `Content-Length`.
- Body streamed and the server declared a length: keep that length.
- Length unknown: send it in chunks. Chunked framing can also carry trailers.
- `HEAD`, 204 and 304 responses have no body, whatever their headers declare.

If delivery fails halfway, `mustWrite` panics with `http.ErrAbortHandler`,
which closes the connection. The client sees a broken transfer rather than a
short body that looks complete.

The reverse problem exists for uploads. If part of a request body was never
read, its bytes would be parsed as the *next* request, so the connection is
closed instead of reused. And an upload under 10 MiB that the client breaks off
is not forwarded at all, because the proxy never saw all of it.

### Live streams

A body that never ends cannot be read completely first. `isLive` recognizes
server-sent events, `multipart/x-mixed-replace`, gRPC and NDJSON by content
type. `relayLive` passes each piece on immediately and records up to 10 MiB as
it goes. Hooks see only the headers, and a live response is never paused.

Two limits remain. Other responses under 10 MiB are still collected before
they are sent on. And because the request is also read first, gRPC client and
bidirectional streaming do not work.

### HTTP/2

`EnableHTTP2` is on by default. The proxy offers `h2` during the TLS handshake
(ALPN), and a client that accepts is served by Go's own HTTP/2 server through a
listener that hands out exactly one connection (`oneConnListener`). Each
stream becomes one `exchange()`.

Upstream, `transportH2` is used only when the client itself chose HTTP/2.
HTTP/1.1 clients get HTTP/1.1 upstream, so the server sees the same kind of
client it would without the proxy.

### WebSockets

A WebSocket starts as an HTTP request with `Upgrade: websocket`.
`relayWebSocket` runs that request through the hooks and Intercept like any
other, performs the handshake upstream, then `copyFrame` passes each frame on
unchanged in both directions and stores up to 1 MiB of its payload. Messages
themselves are recorded but not held; [chapter 17](17-protocols.md) explains how
one is sent again. Closing the proxy ends the connection.

- Client frames are masked with XOR, as the protocol requires. The stored copy
  is unmasked; the forwarded bytes are untouched.
- The `Sec-WebSocket-Extensions` header is removed from the handshake.
  Otherwise the two sides could agree on compression, and the recorded
  messages would be unreadable.

### Changing as little as possible

A tester needs to know that what they see is what was sent. So:

- **Nothing is added.** Go would insert its own `User-Agent`; `upstreamHeaders`
  prevents that. A `Host` header that differs from the URL is kept.
- **`Accept-Encoding` is the one deliberate change.** It is reduced to gzip,
  deflate and zstd, because a Brotli body could not be searched or scanned.
- **`DisableCompression: true`** stops Go's transport from requesting gzip and
  unpacking it behind our back.
- **Compressed responses** are unpacked for hooks only. If no hook changes the
  body, the original bytes are sent.
- **The raw request head** is stored for HTTP/1.1 inside TLS. Plain HTTP is
  parsed by `net/http` first, so its original header order and casing are not
  available.

### Reaching the server another way

- **Upstream proxy.** All connections, including blind tunnels and the
  Repeater, can go through an HTTP or SOCKS5 proxy. With SOCKS5 the host name
  is sent unresolved, so DNS doesn't leak.
- **Invisible mode.** Clients that are not configured for a proxy can be
  redirected to it. A connection that starts with byte `0x16` is TLS and is
  routed by its SNI name; anything else is HTTP and is routed by its `Host`
  header. Scope and the pass-through list apply as they do for CONNECT.
- **Self-protection.** A request for the proxy's own address would loop
  forever. `dial` remembers the local address of each upstream connection, so
  the proxy recognizes itself and answers 508.

### Who can use the proxy

An open proxy on a network relays, and records, anyone's traffic. The default
address is therefore `127.0.0.1:8080`. With `--proxy-addr :8080` other devices
can connect, and Ouroboros prints a warning.

### Tests to know

| Test | Protects |
|---|---|
| `TestHTTPProxyForwardsBodiesLargerThanCaptureLimit` | Full delivery of large bodies |
| `TestHTTPSMITMFramesBufferedResponse` | Framing on a keep-alive connection |
| `TestEventStreamReachesTheClientWhileOpen` | Live streams |
| `TestRequestReachesUpstreamUnchanged` | No added or changed headers |
| `TestMITMServesHTTP2` | HTTP/2 end to end |
| `TestWebSocketRelayOverMITMRecordsFrames` | WebSocket relay and recording |
| `TestIncompleteUploadIsNotForwarded` | Broken uploads |
| `TestProxyDoesNotProxyToItself` | The loop guard |

All are in `internal/proxy/`.
