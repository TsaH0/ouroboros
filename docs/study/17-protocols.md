# 17. Protocol depth: messages, wire formats and identities

## Easy

Modern sites do not only send pages and forms. This chapter is about four things
that a plain "show me the request" view handles badly:

- **WebSockets** are phone calls, not letters. You can't resend a sentence of a
  finished call. You have to call again and say it.
- **GraphQL, event streams and protobuf** are letters in a dense shorthand. The
  viewer writes them out in full.
- **Client certificates** are ID cards. Some servers want to see one before they
  talk, and you must not show your card at every door.
- **A proxy password** decides who may use the proxy at all.

## Medium

### Sending a WebSocket message again

```text
WebSockets pane ── e ──► editor ── Ctrl+J ──► Repeater.SendWebSocket
                                                │ scope check
                                                │ new handshake: same URL, cookies and
                                                │   subprotocol, new key, no compression
                                                │ send one masked frame
                                                │ listen: 5 s for the first reply,
                                                │   then until 1 s of silence, 10 s in all
                                                ▼
                                       new flow + its frames in the store
```

The new connection is a flow of its own with the captured one as its parent, so it
appears in the Logger, and its frames appear in the WebSockets pane.

What it cannot do: if the original connection first sent a login message, the new
one has not. Holding live messages, as Intercept does for requests, is not built.

### The viewers

The *Pretty* mode of every viewer asks `decode.Body` first. *Raw* and *Hex* always
show what was really sent.

| Body | Recognised by | Shown as |
|---|---|---|
| GraphQL | JSON whose `query` parses as GraphQL, or `?query=` | Laid-out query, variables, persisted-query hash |
| Server-sent events | `text/event-stream` | Numbered events with their JSON indented |
| Protobuf | Content type | Field numbers, values, nested messages |
| gRPC, gRPC-Web | Content type | One block per message, unpacked if compressed; trailers |

WebSocket frames do not say what they contain, so `x` switches between text, hex
and protobuf by hand.

### Reaching special servers

| Flag | Effect |
|---|---|
| `--client-cert 'api.test=me.pem,me.key'` | Shows this certificate to `api.test` only |
| `--insecure-upstream` | Accepts any server certificate |
| `--proxy-auth user:password` | Clients of the proxy must log in |

The first two apply to the proxy, the Repeater, the Fuzzer and session macros. None
of them is ever saved.

## In depth

### When is a WebSocket reply complete?

HTTP says where a response ends. WebSocket doesn't even say that a frame *is* a
response. So the only honest rule is silence, with three limits: one for the first
frame, one between frames, one in total. A server that sends a tick every
millisecond runs into the total, a mute one into the first. Pings are answered but
don't count as replies, or a keep-alive would look like an answer.

An upgraded connection from `net/http` has no read deadline. A goroutine reads
frames into a channel, the sender selects on frames, timers and the context, and
closing the connection ends the read (`TestWebSocketSendEnds`).

### An editor must not change what you didn't touch

A text area turns tabs into spaces and drops control characters. If a message does
not survive being loaded into it, the editor shows hex instead. If you change
nothing, the original bytes are sent, not the widget's text.

### Protobuf without a schema

The wire format stores a field number and one of a few wire types, not names or
real types. Wire type 2 may be text, bytes or a nested message, so the decoder has
to guess: if the bytes are printable, they are text; if they parse as fields, a
message; otherwise bytes.

That rule fails in one common case. A nested message whose first field is a
36-character UUID starts with byte `0x0a` (field 1, type 2), then `0x24` (length
36). That is a line break and a dollar sign, so everything is "printable". Real
text seldom starts with a line break *and* parses as a message, so then the message
wins (`TestProtobufWithoutASchema`).

Input is hostile, so nesting stops at 32 levels, and input and output are limited.
Decoding runs on the UI goroutine: the worst 1 MiB of protobuf we could build took
under 10 ms, and GraphQL queries over 256 KiB are not laid out for that reason.

The GraphQL formatter may only change whitespace and optional commas.
`FuzzFormatGraphQLKeepsTokens` states exactly that and lets the fuzzer look for a
counterexample.

### One certificate per host

`tls.Config` has a callback for choosing a client certificate, but it isn't told
which host is asking. Options:

1. `DialTLSContext` knows the address, but Go skips it when an upstream proxy is
   used.
2. One `http.Transport` per certificate, chosen by the URL of each request.

The second works with upstream proxies and HTTP/2, and because each redirect is a
new request, a redirect to another host gets no certificate. It also separates the
connection pools. If a pool were shared, turning verification back on could reuse a
connection that was never verified (`TestUpstreamCertificatesAreVerifiedUnlessTurnedOff`).

Known limit: with an `https://` upstream proxy, Go uses the same TLS settings for
the proxy itself. `--insecure-upstream` then covers the proxy too, and the proxy
could ask for the client certificate.

### Proxy authentication

- Credentials are compared as SHA-256 hashes in constant time, so neither content
  nor length leaks through timing.
- The header is deleted before anything is recorded or forwarded.
- `$OUROBOROS_PROXY_AUTH` exists because other users can read command lines in the
  process list.
- It cannot be combined with `--invisible`. Those clients don't know that they use a
  proxy, so they can't answer a 407, and letting them in would bypass the password.
- Basic authentication is not encrypted on the way to the proxy. It keeps strangers
  out; it does not protect against somebody who can read the network.

### Tests to know

| Test | Protects |
|---|---|
| `TestWebSocketMessageIsSentOnANewConnection` | Handshake, masking, ping, recording |
| `TestWebSocketTextThatTheEditorWouldChangeIsSentUnchanged` | Byte-for-byte resending |
| `TestClientCertificateIsSentOnlyToItsHost` | Your identity is not shown elsewhere |
| `TestProxyAuthentication` | Refusal, CONNECT, and that the password isn't stored |
| `FuzzProtobuf`, `FuzzFormatGraphQLKeepsTokens` | The parsers |

### Interview questions

**How do you decode protobuf without the `.proto` file?**
The wire format gives field numbers and lengths. Names are lost, and
length-delimited fields are ambiguous, so I rank the readings by plausibility and
always offer the raw bytes.

**Why not save `--insecure-upstream`?**
It is a dangerous setting that is easy to forget. Saved, one afternoon with a test
server would turn off verification for every later session.

**How do you test a parser for hostile input?**
Examples for the format, a property for the fuzzer (never crash, never lose a
token), and a benchmark with the worst input I can construct.
