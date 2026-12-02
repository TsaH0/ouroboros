# 3. TLS interception and the CA

## ELI10

HTTPS is a locked box. Your browser only opens a box if it is sealed with a
stamp from someone it trusts (a **certificate authority**, like a notary).
Every website shows the browser an ID card (a **certificate**) stamped by
such a notary.

Ouroboros makes **its own notary stamp** the first time it runs, and you
tell your browser "I trust this stamp too." Now, when the browser asks for
`example.com`, Ouroboros quickly prints an ID card saying "I am
example.com", stamps it with its own stamp, and the browser accepts it.
Ouroboros opens the box, reads it, and talks to the real `example.com` with
a fresh box of its own.

That is why you must **never share** Ouroboros's stamp (its private key):
with it, anyone could fake any website to your browser.

## ELI-Fresher

### The pieces of TLS you need

- **Certificate:** a public key + a name (`example.com`) + validity dates,
  signed by an issuer.
- **Chain of trust:** the browser accepts a certificate if it is signed by
  a CA in its trust store, possibly via intermediates.
- **SNI (Server Name Indication):** in the very first TLS message
  (ClientHello) the browser says which host it wants, in clear text. A
  server hosting many sites uses it to pick a certificate. Ouroboros uses
  it to know *which name to forge*.
- **SAN (Subject Alternative Name):** where the hostname actually goes in a
  modern certificate (`DNSNames` or `IPAddresses`). Browsers ignore the
  Common Name for hostname checks.
- **ALPN:** the client and server agree on the application protocol
  (`h2` or `http/1.1`) during the handshake.

### What Ouroboros does

1. **Once:** load or create a CA (`ca.go` `LoadOrGenerateCA`): an ECDSA
   P-256 key and a self-signed certificate, `IsCA: true`,
   `KeyUsage: CertSign | CRLSign`, valid 10 years, `MaxPathLen: 0`.
   Saved as `~/.config/ouroboros/ca.pem` (mode 0644) and `ca-key.pem`
   (mode 0600) in a 0700 directory.
2. **You** install `ca.pem` in your OS or browser trust store
   (`ouroboros --install-ca > ouroboros-ca.pem` prints it).
3. **Per CONNECT to an in-scope host:** hijack the connection, answer
   `200`, and run a TLS *server* on it whose `GetCertificate` callback
   signs a leaf certificate for the SNI name on demand (`signer.go`
   `SignHost`), caching it per hostname.
4. **Read requests in clear text**, forward each one upstream over a new,
   real TLS connection (the shared `http.Transport` verifies the real
   server's certificate normally), and write responses back.

```text
 browser ──TLS (leaf for example.com, signed by Ouroboros CA)──► Ouroboros
 Ouroboros ──TLS (example.com's real certificate, verified)──► example.com
```

Two separate TLS sessions; the proxy sees plain HTTP in the middle.

## ELI-Professional

### The CA: choices and why

| Choice | Why |
|---|---|
| ECDSA P-256 | Fast to generate (leaf certs are made on the request path), small, universally supported. RSA-2048 key generation takes tens to hundreds of milliseconds (it searches for primes); P-256 is well under a millisecond. |
| `MaxPathLen: 0` (with `BasicConstraintsValid`) | This CA may sign leaf certificates only, not intermediate CAs. Limits the damage if the key leaks: an attacker could still impersonate sites to *your* machine, but cannot mint sub-CAs. |
| 10-year validity | Users install it once. (Trade-off: a leaked key is useful for a long time. A per-engagement CA with short life is the safer design.) |
| `NotBefore = now − 24 h` | Tolerates clock skew between machines. |
| 128-bit random serial | Required uniqueness; avoids browsers caching an old cert with the same issuer+serial. |
| Key file 0600, dir 0700 | Only your user can read the key. The cert is public (0644). |

### The leaf signer

```go
template := &x509.Certificate{
    SerialNumber: rand 128-bit,
    Subject:      pkix.Name{Organization: []string{"Ouroboros MITM"}},
    DNSNames:     []string{hostname},          // or IPAddresses for an IP
    NotBefore:    now - 24h, NotAfter: now + 365 days,
    KeyUsage:     KeyEncipherment | DigitalSignature,
    ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
}
der := x509.CreateCertificate(rand, template, ca.X509, &leafKey.PublicKey, ca.Cert.PrivateKey)
tlsCert := &tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: leafKey, Leaf: parsed}
certCache.Store(hostname, tlsCert)
```

Details worth being able to explain:

- **The chain includes the CA cert** (`[der, caDER]`) so clients that need
  the issuer in the handshake can build the path.
- **IP targets** get `IPAddresses` instead of `DNSNames`; a certificate for
  `10.0.0.5` in `DNSNames` would be rejected.
- **SNI normalisation:** `GetCertificate` takes `hello.ServerName`, falls
  back to the CONNECT host if the client sent no SNI (IP connections),
  strips any port, lower-cases and trims, so `Example.COM` and
  `example.com` share one cache entry.
- **Cache:** a package-level `sync.Map` keyed by hostname. Unbounded and
  never expires within a process; leafs are valid a year, so expiry is not
  a practical problem. Two concurrent first requests for a new host may
  both generate a certificate; the second `Store` wins; both are valid.
  (`LoadOrStore` would avoid the duplicate work.)
- **Wildcard/SAN coverage:** one cert per exact name. A page loading 40
  subdomains makes 40 certs. Fine at this scale.

### The handshake and its failure classification

The TLS handshake runs with a 10-second context. If it fails, the code
classifies the error to give the user an actionable message in the flow's
`Error` field (`mitm.go:88–123`):

- Strings like `unknown authority`, `bad certificate`, `unknown ca`,
  `alert`, `eof`, `connection reset` → **browser fault**: the browser does
  not trust the CA (not installed, wrong store, certificate pinning, HSTS
  preload pins), or it gave up.
- `timeout` / `deadline` → **browser/timeout**.
- Otherwise, if the CA is missing → **proxy fault (CA not loaded)**; if
  the message mentions `cert` → **proxy fault (cert gen)**.

The message includes an install hint. A comment explains a real
constraint: **do not log to stderr here**, because Bubble Tea owns the
terminal in alternate-screen mode and any stray write corrupts the
display. Errors therefore travel as data (a failed flow in History), not
as log lines.

String-matching error messages is brittle (they change between Go
versions). The robust version uses `errors.As` for
`tls.AlertError` / `*tls.CertificateVerificationError` and `net.Error`
`Timeout()`; worth offering as an improvement.

### Upgrading from Sentinel without breaking trust

The project was renamed Sentinel → Ouroboros on 2026-08-07, and the
config directory moved from `~/.config/sentinel` to `~/.config/ouroboros`.
A new directory means a new CA, which means every browser that trusted the
old CA would suddenly show certificate errors. `LoadOrGenerateCA` therefore
**prefers the legacy CA if it exists** and copies it to the new path
(`7a4faa5`, tested by `TestLoadOrGenerateCA_MigratesLegacySentinelCA`).
Interview point: *a rename is a migration; the trust anchor is user
state.*

One side effect: because the legacy path is checked first on **every**
start, if the old directory still exists its CA keeps overwriting the new
one. Harmless while they are identical; surprising if someone deliberately
regenerated the new CA.

### Scope decides what gets decrypted

```go
u := &url.URL{Scheme: "https", Host: host}
if p.ca != nil && p.scope.Evaluate(u) {   // in scope → MITM
    p.mitmConnect(w, r, flow, host); return
}
// else blind tunnel
```

This is the most important design decision in the proxy for a *security*
tool: out-of-scope HTTPS (your bank, your email, the browser's telemetry)
is never decrypted or stored. Since the default scope is `*` (everything,
chapter 5), by default everything is decrypted; narrowing scope narrows
decryption.

### Things clients do that defeat MITM (know these)

- **Certificate pinning** (mobile apps, some desktop apps): the app only
  accepts specific keys; your CA is ignored → handshake fails ("browser
  fault" in History).
- **Firefox** uses its own trust store unless
  `security.enterprise_roots.enabled` is set; Chromium on Linux uses NSS
  (`~/.pki/nssdb`). The README warns about this.
- **HSTS** does not stop MITM by itself (your CA is trusted), but
  **preloaded pins** in some browsers for some domains can.
- **Encrypted ClientHello (ECH)** hides SNI from passive observers; a
  proxy that terminates TLS still sees the inner name because it is the
  server in that handshake.
