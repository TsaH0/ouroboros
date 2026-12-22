# 3. TLS interception and the CA

## Easy

HTTPS is a locked box. A website proves who it is with an ID card (a
**certificate**), and your browser accepts the card only if it was stamped by
a notary it trusts (a **certificate authority**, or CA).

Ouroboros makes **its own notary stamp** the first time it runs, and you tell
your browser: "I trust this stamp too." When the browser asks for
`example.com`, Ouroboros quickly prints a card that says "I am example.com" and
stamps it. The browser accepts it and hands over the box. Ouroboros opens it,
reads the content, and sends it to the real `example.com` in a new locked box.

So **never share** the stamp, which is the CA's private key. Whoever has it can
pretend to be any website to your browser.

## Medium

### The parts of TLS you need

- **Certificate:** a public key, a name and an expiry date, signed by an
  issuer.
- **Chain of trust:** a browser accepts a certificate if its chain of issuers
  ends at a CA in its trust store.
- **SNI** (Server Name Indication): the host name the browser asks for,
  usually readable in the first message of the handshake. Ouroboros uses it to
  decide which name to put on the certificate.
- **SAN** (Subject Alternative Name): the certificate field that holds the host
  name or IP address. Browsers ignore the older Common Name field.
- **ALPN:** how both sides agree on HTTP/1.1 or HTTP/2 during the handshake.

### What Ouroboros does

1. **Once:** `LoadOrGenerateCA` loads the CA or creates it. It is saved as
   `~/.config/ouroboros/ca.pem` and `ca-key.pem`.
2. **You** add `ca.pem` to your browser or system trust store.
3. **For each CONNECT to a host in scope:** the proxy answers `200` and acts as
   a TLS server. Its `GetCertificate` callback signs a certificate for the
   requested name, or takes it from the cache.
4. **Inside,** it reads plain HTTP and forwards every request over a second TLS
   connection. There it checks the real server's certificate as usual.

```text
browser ══ TLS, certificate signed by the Ouroboros CA ══► Ouroboros
Ouroboros ══ TLS, the real certificate, verified ══► example.com
```

There are two separate TLS sessions, and readable HTTP in between.

## In depth

### Choices in the CA

| Choice | Why |
|---|---|
| ECDSA P-256 | Keys are quick to generate, which matters because leaf keys are made while a browser waits. RSA key generation has to search for large primes and is far slower. |
| `MaxPathLen: 0` | The CA can sign certificates for hosts, but not for other CAs. |
| Valid for 10 years | You install it once. The downside: a stolen key stays useful for a long time. A short-lived CA per engagement would be safer. |
| `NotBefore` 24 hours ago | Tolerates clocks that disagree. |
| Random 128-bit serial number | Two certificates from one issuer must not share a serial number. |
| Key file 0600, directory 0700 | Only your user can read the key. |

**A damaged CA is an error, not a reason to make a new one.** A replacement
would break every client that trusts the old CA, without telling anyone why.
Ouroboros reports the problem and tunnels HTTPS unread until you fix it
(`TestDamagedCAIsNotReplaced`).

### Signing a leaf certificate

`SignHost` in `internal/proxy/signer.go` creates a key and a certificate with:

- the host name in `DNSNames`, or an IP address in `IPAddresses` (an IP
  address in `DNSNames` would be rejected),
- the extended key usage "server authentication",
- a validity of one year,
- a chain that includes the CA certificate.

The name comes from SNI. If the client sent none, which is normal for IP
addresses, the host from the CONNECT line is used. The port is removed and the
name is lowercased, so `Example.COM` and `example.com` share an entry.

### The certificate cache

`certLRU` keeps 512 certificates: a linked list for the order of use, a map for
lookup, and one mutex. Three properties to defend:

- **Bounded.** The least recently used certificate goes first. Making it again
  is cheap.
- **Keyed by CA and host.** If the CA changes, a certificate signed by the old
  one can never be served.
- **Renewed early.** An entry that expires within 24 hours is replaced, so a
  long-running proxy never serves an expired certificate.

Two simultaneous first requests may both create a certificate. Both are valid
and the last one is kept, so no extra locking is needed. The guard is
`TestCertCacheBoundedAndCAScoped`.

### When the handshake fails

The handshake may take 10 seconds. If it fails, the CONNECT flow is stored as
failed, and its error names the likely culprit:

- The browser doesn't trust the CA, uses pinning, or gave up.
- The handshake timed out.
- The proxy has no CA, or couldn't create a certificate.

The message includes a hint on how to install the CA. The error is stored as
*data* because printing it would damage the screen: the UI owns the terminal.

`describeHandshakeError` recognizes these cases by searching the error text.
That is fragile, because Go may change its wording. Checking error types with
`errors.As` would be the better solution, and is a good improvement to offer.

### HTTP/1.1 or HTTP/2

The proxy offers `h2` and `http/1.1`, and the client picks. For HTTP/1.1,
Ouroboros parses the request head itself (`readRequestHead`), so it can store
the exact bytes. The head may be at most 1 MiB. HTTP/2 has no such text form;
its frames go to Go's HTTP/2 server.

### Scope decides what gets decrypted

```go
if p.ca != nil && (p.scope == nil || p.scope.Evaluate(u)) && !p.passThrough(host) {
    // decrypt
}
// otherwise: blind tunnel
```

For a *security* tool this is the most important decision in the proxy. Your
bank, your mail and your browser's telemetry are neither read nor stored
unless they are in scope. Two caveats:

- The default scope is `*`, so everything is decrypted until you narrow it.
- Invisible mode has no CONNECT request to check, and decrypts every TLS
  connection it receives.

### A rename that nearly broke trust

The project was called Sentinel at first. Renaming it moved the configuration
directory, which would have created a new CA. Every browser that trusted the
old one would have shown errors on every site. `LoadOrGenerateCA` therefore
copies the old CA when there is no new one yet (`7a4faa5`, guarded by
`TestLoadOrGenerateCA_MigratesLegacySentinelCA`).

The point for an interview: *a rename is a migration, and a trusted
certificate is user data that lives on other machines.*

The first version copied it on *every* start, so a CA the user had replaced
came back for as long as the old directory existed. A migration must run once
(`TestLegacyCADoesNotReplaceTheCurrentOne`).

### What still defeats interception

- **Certificate pinning.** The app accepts only certain keys and refuses ours.
  Put the host on the pass-through list.
- **Separate trust stores.** Firefox has its own, and Chromium on Linux uses
  NSS. Installing the CA in the system store is not enough.
- **Mutual TLS.** The server asks for a client certificate the proxy doesn't
  have.
- **HTTP/3.** It runs over UDP and bypasses a TCP proxy. Browsers normally fall
  back to TCP when a proxy is configured.
- **HSTS** is *not* an obstacle by itself: it demands valid HTTPS, and with the
  CA installed the certificate is valid.
