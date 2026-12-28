# Client identity

Agentic attackers rotate source IPs through cloud hosts, residential proxies and VPNs, so Bindii builds a richer identity for every request. It is available to every pipeline stage as `RequestContext.Client` in both proxy and middleware modes.

| Field | Source |
| --- | --- |
| `IP`, `IPSource` | TCP peer, PROXY protocol, `Forwarded` or `X-Forwarded-For` (see below) |
| `JA4` | TLS ClientHello, captured beneath `crypto/tls` |
| `H2Fingerprint` | HTTP/2 connection preface, captured above `crypto/tls` |
| `HeaderFP` | Header names and HTTP version |
| `UserAgent` | Truncated to 256 bytes |
| `ASN`, `ASNOrg`, `Country`, `Prefix`, `IsDatacenter`, `IsTorExit` | Optional enrichment files |
| `CorrelationKey`, `CommonKey` | Salted cross-IP key and popularity flag |
| `Embedded` | A page of another site made the browser send the request, without a click: `Sec-Fetch-Site: cross-site`, unless somebody opens a page (`Sec-Fetch-User: ?1`, which Safari never sends), a WebSocket with the `Origin` of another host, or a page that is loaded in advance. Such requests have a correlation key of their own and are counted apart from others of the address |
| `OwnKey` | The correlation key that such a request would have otherwise. Decisions and feeds that name it apply as well |
| `Picture` | The browser asked for a picture, a sound or a video on a page of this site (`Sec-Fetch-Dest`) |

Fingerprints can be forged with tools such as uTLS. Bindii treats them as correlation signals, never as proof of identity.

## Client IP

- The default is the TCP peer. IPv4-mapped IPv6 addresses are normalised to IPv4.
- When the peer is in `server.trusted_proxies`, Bindii walks the headers listed in `identity.forwarded_headers`, in order, right to left, stopping at the first address that is not trusted. An unparsable hop stops the walk. Headers from untrusted peers are ignored.
- If requests come from an internal address that is not in `server.trusted_proxies` and names clients in one of these headers, Bindii logs a warning, at most once an hour. This is most likely a load balancer that you have not listed. All visitors have its address then, and one who attacks has everybody held. A CDN has public addresses, where Bindii cannot tell it from a visitor who makes the header up: list its networks yourself. It also warns if a listed proxy names the client in a header that is not read.
- `identity.forwarded_headers` defaults to `[x_forwarded_for]`. Add `forwarded` (RFC 7239), for example `[forwarded, x_forwarded_for]`, only if your proxies set or overwrite `Forwarded`: nginx and HAProxy append to `X-Forwarded-For` but pass a client's `Forwarded` header through unchanged by default, so trusting it would let any client choose its own address.
- `server.proxy_protocol: true` accepts PROXY protocol v1 and v2 headers on the proxy listeners, only from trusted proxies. The header is read on the connection's first read, not in `Accept`, so a slow or silent peer never delays other connections. A trusted peer that does not send a valid header within 5 seconds has its connection closed. `LOCAL` and `UNKNOWN` headers (load balancer health checks) keep the TCP peer. Changes to `trusted_proxies` and `proxy_protocol` apply to new connections immediately on reload.
- After a PROXY header, forwarding headers are evaluated from the PROXY source address (only a trusted peer can send a PROXY header, and the address it claims must itself be trusted for forwarding headers to apply). The JA4 header is evaluated on the immediate TCP peer, never on an address claimed in a PROXY header.

## JA4

`internal/identity` parses the ClientHello with bounds checks (16 KiB record limit, messages split across records reassembled; up to 32 KiB captured, enough for large post-quantum ClientHellos) and computes JA4 per the FoxIO specification: protocol, TLS version from `supported_versions`, SNI, cipher and extension counts, first ALPN value, then truncated SHA-256 hashes of the sorted ciphers and the sorted extensions plus signature algorithms. GREASE values are ignored. The output matches FoxIO's reference values; see `internal/identity/testdata` and `TestJA4ReferenceVectors`.

Capture happens in a listener wrapper that records the first bytes of each TLS connection while passing them through unchanged. Recording stops once the ClientHello is complete; it is parsed straight away and the bytes are released, unless `identity.debug_capture` is on, which also exposes `JA4Raw`. Parsing errors produce an empty fingerprint and never affect the connection.

For plain HTTP, `JA4` is empty. If the client's address comes from a forwarding header, everything that belongs to the connection (its handshake, the HTTP/2 preface and the order of headers) is that of the proxy, which sends the requests of many clients on it. Bindii uses none of it then.

Behind a TLS-terminating load balancer, set `identity.ja4_header` (for example `X-JA4`): the header is accepted only when the immediate TCP peer is a trusted proxy and the value is syntactically valid JA4, and it then takes precedence over the locally captured JA4. The header is stripped from every request before forwarding, including requests that skip inspection.

JA4 is BSD 3-Clause licensed; see [licensing.md](licensing.md).

## HTTP/2 fingerprint

For h2 connections Bindii records up to 32 KiB of decrypted client bytes and passively parses the preface, the first SETTINGS frame (IDs and values in order), the connection WINDOW_UPDATE increment, PRIORITY frames and the pseudo-header order of the first HEADERS block (decoded with HPACK). The raw form is `SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO_HEADER_ORDER`, for example `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`, and `H2Fingerprint` is the first 12 hex characters of its SHA-256. If the capture ends inside a very large first HEADERS frame, the SETTINGS, WINDOW_UPDATE and PRIORITY parts are kept and the pseudo-header order is left empty. Cleartext h2c connections are fingerprinted the same way.

Capture above `crypto/tls` relies on `net/http` (Go 1.27 and later) detecting TLS through `ConnectionState` and `HandshakeContext`. Go 1.27 is therefore the module's minimum version, and `TestCaptureKeepsTLSSemantics` guards the behaviour.

## Header fingerprint

`HeaderFP` is the first 12 hex characters of SHA-256 over the HTTP version and the header names (never values):

- **HTTP/1.x:** names in wire order, taken from the raw request head of the first request on each connection. Go canonicalises header names into a map that does not preserve order, so the order is read from the captured bytes. Only the first request head on each connection is captured; every request on the connection uses that order (later requests are not re-sniffed).
- **HTTP/2, and HTTP/1.x where the head was not captured (for example in middleware mode, or behind a proxy that forwards requests):** the sorted set of header names (presence only), because order is not available. For HTTP/2 the pseudo-header order is covered by `H2Fingerprint`.

`HeaderFP` varies with request type (a page, a fetch and an image carry different headers), so it is a per-request signal for logs and detectors and is **not** used in the correlation key. The key uses a stack fingerprint instead: the HTTP major version plus the relative wire order of a fixed core set (`host`, `connection`, `accept`, `accept-encoding`, `accept-language`, `user-agent`) from the connection's captured request. Where wire order is unavailable (HTTP/2, middleware) it is just the version, and the key is driven by JA4, the HTTP/2 fingerprint, user agent and language. Behind a proxy that forwards requests it is empty: the version is that of the proxy's connection.

This is Bindii's own format. It is not JA4H.

## Network enrichment

```yaml
identity:
  geoip:
    asn_db: "/var/lib/bindii/geo/asn.mmdb"        # MaxMind GeoLite2-ASN or DB-IP ASN Lite
    country_db: "/var/lib/bindii/geo/country.mmdb"
  datacenter_asns_file: "/etc/bindii/lists/datacenter-asns.txt"  # one ASN per line
  tor_exits_file: "/var/lib/bindii/lists/tor-exit-nodes.txt"     # one IP per line
  prefixes_file: ""                               # optional "CIDR ASN" BGP prefix dataset
  forwarded_headers: [x_forwarded_for]            # add "forwarded" only if your proxies set it
  refresh_interval: 60s
```

All files are optional. Missing files leave their fields empty and are logged once, as a warning unless it is the default path. Files are checked for changes every `refresh_interval` (and on configuration reload) and reloaded atomically; a file that fails to load keeps its previous contents. MMDB databases are read into memory rather than memory-mapped, so an updater rewriting a file in place cannot corrupt a live reader. There is no per-request file I/O.

`Prefix` is the longest matching prefix from `prefixes_file`, otherwise /24 for IPv4 and /48 for IPv6. `IsDatacenter` is set when the ASN is listed in `datacenter_asns_file`.

## Correlation key

```
CorrelationKey = hex(HMAC-SHA256(salt, JA4 | H2Fingerprint | stack fingerprint | UA family/major | Accept-Language))[:16]
```

- The key excludes the IP, so one actor rotating IPs groups together.
- The user agent is normalised to family and major version (for example `chrome/142`); `Accept-Language` to its first four lower-cased tags. Either can be dropped with `identity.correlation.include_user_agent` and `include_accept_language`.
- The salt for each period is `HMAC-SHA256(deployment secret, period)`, rotated every `salt_rotation` (default 24 h). The secret is read from `identity.correlation.secret_file`, or created with mode 0600 at `<state.data_dir>/correlation.secret`. Replicas that share the secret produce the same keys, keys survive restarts within a period, and keys cannot be compared across deployments or periods. In embedded mode nothing is written to disk: pass `middleware.Options.CorrelationSecret` (or set `secret_file`) so replicas agree; otherwise each process uses its own secret.
- Common-key counting is per process: each replica sets `CommonKey` from the distinct IPs it has seen itself.
- When the salt rotates, popularity carries over: a fingerprint that was common in the previous period is still flagged common from the first request of the new period.
- Popular fingerprints (common browsers) collide across many legitimate users. Bindii tracks distinct IPs per key in a sliding window and sets `CommonKey` when a key exceeds `common_threshold` (default more than 50 distinct IPs in `common_window`, default 10 minutes). The addresses of one public IPv6 /64 count as one, because every host has that many; those of an internal network (`fd00::/8`) count one by one. So people who share a public /64, in an office for example, count as one, as they do behind one IPv4 address: a browser that only they use is not taken for a popular one. Scoring lowers the weight of correlation signals for common keys. The tracker is bounded by `max_keys`, 1,024 IPs per key and 500,000 for all keys together. When there are too many keys, those seen from the fewest addresses go first. When there are too many addresses, those with more than about 64 fingerprints go first, then what is more than twice `common_threshold` for a key, and then the keys not used for longest. So invented fingerprints do not displace popular ones, unless they come from many thousands of addresses, which a single IPv6 /48 has.

```yaml
identity:
  correlation:
    include_user_agent: true
    include_accept_language: true
    salt_rotation: 24h
    secret_file: ""                 # default <state.data_dir>/correlation.secret
    common_threshold: 50
    common_window: 10m
    max_keys: 100000
```

## Performance

`BenchmarkIdentityResolve` resolves a full identity (IP, header fingerprint, user agent normalisation, enrichment with no files, correlation key and common-key tracking) in about 1 microsecond, well inside the 1 ms inspection budget. JA4 and HTTP/2 fingerprints are computed once per connection and reused by every request on it.
