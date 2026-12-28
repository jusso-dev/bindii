# Reverse proxy and middleware

Bindii runs one request pipeline in two shapes:

1. **Standalone reverse proxy** (`bindii serve`): terminates or forwards HTTP(S) in front of upstream apps.
2. **Embeddable middleware** (`pkg/middleware`): wraps a Go `net/http` handler in the same process.

Both use the same `proxy.Engine`, so every detection stage is written once.

## Pipeline

Stages run in order on the request goroutine: identity, decision lookup, deception, behavioural scoring, scenarios and the rollout gate, then the request is forwarded. Later features register their stages; this release ships the engine with identity resolution only.

- **Identity** is resolved first, under panic recovery, and is skipped (falling back to the TCP peer address) while the circuit breaker is open.
- **Inspection budget** (`inspection.budget`, default `1ms`): every stage shares one deadline. Once it is exceeded the remaining stages are skipped (or the request is answered with 503 under `fail_mode: closed`). Failing open never undoes a decision: the actions of completed stages still apply, including one that completed late, so a blocked client cannot get through by padding its requests to slow inspection down. The same holds when a later stage fails with an internal error. The counter `bindii_inspection_budget_exceeded_total` increments.
- **Stages must honour their context.** The engine cannot pre-empt a stage; a stage that ignores the deadline delays the request until it returns. A stage that gives up when its context expires returns the context's error, and contributes no action. Stages must not block on I/O. Stages that read the request body declare it, and the bounded body prefix is read before the budget starts so slow uploads do not count against it.
- **Panics** in a stage are recovered, counted as internal errors, and handled according to `fail_mode`.
- **Decision database**: when it cannot be opened at start (because it is damaged, for example), Bindii runs without it, or does not start under `fail_mode: closed` ([operator-guide.md](operator-guide.md), Damaged state).
- **Circuit breaker**: `error_threshold` internal errors within `window` open the breaker for `cooldown`. While open, inspection is skipped and traffic is forwarded (or answered with 503 under `fail_mode: closed`), and the gauge `bindii_circuit_open` is 1. Upstream errors are not inspection errors and never trip the breaker.
- **Enforcement**: the strongest action from the stages is the intended action. In `mode: shadow` enforcing actions are recorded as shadow log entries and the request proceeds. Enforced responses use a generic body that does not reveal the reason.

## Configuration

```yaml
proxy:
  routes:
    - host: "api.example.com"     # exact host, "*.example.com" or "*"
      path_prefix: "/"
      upstream: "http://127.0.0.1:3000"
      preserve_host: false        # send the client's Host header upstream
    - host: "*"
      path_prefix: "/static/"
      upstream: "http://127.0.0.1:3001"
      h2c: false                  # HTTP/2 over cleartext to this upstream
  max_request_body_inspect: 64KiB # buffer at most this much for inspection; the rest streams
  response_header_timeout: 30s
  idle_conn_timeout: 90s
  h2c: false                      # accept HTTP/2 over cleartext on server.listen
  redirect_http: false            # redirect server.listen to HTTPS when TLS is enabled
inspection:
  budget: 1ms
  fail_mode: open                 # open | closed
  circuit_breaker:
    error_threshold: 20
    window: 30s
    cooldown: 60s
tls:
  enabled: false
  listen: ":443"
  certificates:
    - cert_file: /etc/bindii/tls.crt
      key_file: /etc/bindii/tls.key
  acme:
    enabled: false
    email: ""
    domains: []
    cache_dir: "/var/lib/bindii/acme"
    staging: false
    http_listen: ":80"            # HTTP-01 challenges; everything else redirects to HTTPS
  min_version: "1.2"
```

With no routes, every request goes to `upstream.url`. With routes, nothing does. Route matching prefers an exact host, then the longest wildcard host, then any host; within a host the longest path prefix wins. Case does not matter, nor does a full stop at the end of the name (`api.example.com.`). Unmatched requests get a generic 404.

## Forwarding headers

`httputil.ReverseProxy` with `Rewrite` removes inbound `Forwarded`, `X-Real-IP` and `X-Forwarded-*` headers. Bindii also removes the others in which proxies and CDNs name the client, and which many applications believe (`Client-IP`, `X-Client-IP`, `True-Client-IP`, `X-Cluster-Client-IP`, `X-Original-Forwarded-For`, `CF-Connecting-IP`, `CF-Connecting-IPv6`, `CF-Pseudo-IPv4`, `Fastly-Client-IP`, `Fly-Client-IP`, `X-Azure-ClientIP`, `X-Azure-SocketIP`, `X-Appengine-User-IP`, `X-Appengine-Remote-Addr`, `DO-Connecting-IP`, `X-Envoy-External-Address`, `CloudFront-Viewer-Address`, `X-Sucuri-ClientIP`, `Incap-Client-IP`, `X-Forwarded`, `Forwarded-For`, `Proxy-Client-IP`, `WL-Proxy-Client-IP`, `X-Clientside`, `X-GT-ClientIP`, `X-Middleton-IP`, `X-SP-Forwarded-IP`, `ICO-X-Forwarded-For`, `X-CDN-Any-IP`, `Remote-IP`), and `X-Script-Name`, which some applications (pgAdmin, calibre-web) cut off the path. It keeps these only when the TCP peer is inside `server.trusted_proxies`, then appends the peer address to `X-Forwarded-For`.

A trusted proxy has to set or remove each of these that your application reads. Most pass on what they do not know: behind nginx, a visitor who sends `True-Client-IP` still chooses what the application finds there, unless nginx removes it (`proxy_set_header True-Client-IP "";`).

Some headers are removed whoever sends them, because a proxy in front passes on what the client sent:

- **A path in `X-Original-URL` or `X-Rewrite-URL`.** Some frameworks and servers (IIS with URL rewriting, Zend Framework 1, old versions of Symfony and Drupal) serve it instead of the path that was asked for, which is the one that Bindii has inspected and compared with the allowlist. A whole address (`https://...`) from a trusted proxy stays: nginx tells a login service with it what the visitor wants (`auth_request`).
- **Names with something else than hyphens**, such as `X_Forwarded_For` or `X.Forwarded.For`. CGI, WSGI and Rack do not tell the first from `X-Forwarded-For`, and PHP neither of them.
- **Where the application is mounted**, in `SCRIPT_NAME`, `PATH_INFO` or `Daphne-Root-Path`. Some servers for Python cut that off the path, so `/status/admin` would become `/admin` after Bindii has compared it with the allowlist. Set it in the server's own configuration.

Hop-by-hop headers (including any listed in `Connection`) are never forwarded. Request smuggling defences rely on Go's HTTP parser, which rejects conflicting `Content-Length` and `Transfer-Encoding`.

### The Host header

By default the application gets its own address (`127.0.0.1:3000`, say) as `Host`, and the name that the visitor asked for in `X-Forwarded-Host`. Set `upstream.preserve_host: true` to pass on the visitor's `Host` everywhere, or `preserve_host: true` on a route. Many applications need it, unless they read `X-Forwarded-Host`:

- WordPress and others that send visitors to the right address answer every request with a redirect to itself ("too many redirects" in the browser). Bindii logs a warning when it sees that.
- Frameworks that compare the `Origin` of a form with `Host` (Django, Rails) refuse the forms.
- Servers with several sites (virtual hosts) show the wrong one.
- Requests signed for a host name (S3) fail.

Leave it off if the upstream is somebody else's service that knows only its own name.

## What passes through unchanged

Apart from these headers, the application sees the request the client sent, and the client the response the application gave: raw path and query (also a query that does not parse, such as `?q=50%`), repeated headers, bodies, response trailers and early hints. A response without a `Content-Type` stays without one. `TestProxyIsTransparent` and `TestProxyIsTransparentHTTP2` compare random exchanges with and without Bindii, the latter for clients and applications that speak HTTP/2.

A request may reach the application more than once only if that is safe. When the upstream closes a connection that Bindii has kept open, Go's HTTP client repeats a request without a body (GET, HEAD, OPTIONS, TRACE) on another, as often as that happens, and any request of which nothing had been sent. Bindii does the same for PUT and DELETE, once and on a new connection, unless more of the body than its inspected start had been read (large bodies, and those without a length), and for all of these if the connection was lost because another client went away. A POST or PATCH that was partly sent is never repeated: the client gets a 502.

When a client goes away before the application has answered, as a browser does when its user moves on or a search box looks up the next letter, Bindii cancels the request to the application too. It still counts as a request, but not as an error of the client or the application: its status is recorded as 0. In embedded mode the application itself may still answer, often with a 500 because its query was cancelled. That answer is recorded as 0 too, except over HTTP/1.1 without a trusted proxy in front, where a client that only stopped sending looks the same and still reads the answer.

What HTTP lets a proxy change may change: reason phrases, the case of header names, characters in the path that must be escaped, and repeated `User-Agent` or `TE` headers. Trailers of requests, which HTTP allows a proxy to drop, are dropped: no application should depend on them, and they would pass uninspected.

## Timeouts

| Setting | Value | Why |
| --- | --- | --- |
| `ReadHeaderTimeout` | 5 s | Slowloris protection |
| `ReadTimeout` | 60 s | Bounds the time to read a request without its body. Hijacked (WebSocket) connections are not affected because Go clears connection deadlines on hijack; `TestWebSocketOutlivesReadTimeout` covers this |
| Request bodies | 60 s | How long Bindii waits for the next part of a body, and in all, unless the client keeps up 1 KiB per second. Only time spent waiting for the client counts, so an upload may take as long as it needs, also if the application is slow. A client that stops, or only keeps the connection busy, gets a 408. Once the application has begun to answer, a client may be silent, as in a gRPC stream. Over HTTP/1.1 too, the client gets an answer that comes before the whole body is there, a 413 for example. Afterwards Bindii reads up to 256 KiB of what is left, for 60 s at most, to keep the connection. For a client that waits for `100 Continue`, early hints (103) that arrive before its body are left out |
| `WriteTimeout` | 0 | A write timeout would cut off server-sent events, long downloads and streaming APIs. WebSocket connections are hijacked and have deadlines cleared |
| Responses that nobody reads | 60 s, or 10 min | How long Bindii waits for a client to take the next part of a response, a WebSocket's data included. A client that never reads would otherwise tie up a connection to the application for ever, and over HTTP/2 hundreds of them. Somebody who pauses a video, or a program that works on what it has got so far, may take longer: up to 20 responses of a client may wait for 10 minutes, as long as there are not more than 1,000 in all. So may up to 250 that wait for their turn on an HTTP/2 connection with a slow line, and whatever goes to a proxy in front (`server.trusted_proxies`, or an address on an internal network), which has the connections of many. A browser asks for the rest of a paused video or download when it goes on |
| `server.idle_timeout` | 120 s | How long a connection is kept without a request. A load balancer in front has to be the first to give up a connection, or now and then it sends a request on one that Bindii is closing, and the client gets a 502. The default is enough for nginx and AWS (60 s). Google Cloud keeps connections for 600 s, which cannot be changed: set `620s` there |
| `MaxHeaderBytes` | 32 KiB | Header size limit |

### Connections

A connection takes up tens of kilobytes even if nothing happens on it, and one client can open tens of thousands. Bindii keeps `server.max_connections` open. When there are more, it closes some that wait for a request, as nginx does: first those of whoever has most connections, and of these the ones that have waited longest. Browsers and load balancers open a new one when they need it. A connection has to have waited for ten seconds, or for one if its client has more than eight. If the requests under way are too many by themselves, no connection is closed, because that would not help.

Requests under way go on. Only at twice the number does Bindii end some, and only those of a single client on the internet that has an eighth of them or more, never those of `server.trusted_proxies` or of an address on an internal network (`100.64.0.0/10` included). If a load balancer or CDN with public addresses is in front of Bindii, list it there. With `server.proxy_protocol`, a connection counts for the client that the load balancer names. Over HTTP/2, each request under way counts as well, and so does a request with a body. A connection over HTTP/2 with a body of more than 64 KB, or without a length, counts for 16 more, because up to a megabyte of what clients send is kept until the application reads it.

`bindii_open_connections` and `bindii_connections_closed_total` show it, and the log has a line `too many open connections` once a minute.

### Upstream connections

Upstream connections use `response_header_timeout` (capped by `upstream.timeout`) and `idle_conn_timeout`, and never use environment proxy settings.

## Protocols

- HTTP/1.1 and HTTP/2 (over TLS, negotiated with ALPN) from clients.
- HTTP/2 to `https://` upstreams when they offer it; `h2c: true` per route for cleartext HTTP/2 upstreams. An `h2c` route speaks only HTTP/2, so do not set it on routes that carry WebSocket upgrades.
- Not HTTP/3. If your application speaks it (Caddy does by default, nginx with `listen ... quic`), close its UDP port to the outside, as you do with its TCP port: who uses it gets past Bindii. Bindii removes `Alt-Svc` from responses where it offers the same host, or browsers would go there by themselves. Those that have seen it before may remember it for as long as it said, 30 days with Caddy, so they still go there while the port is open. Alternatives at another host stay, and so does all of it if the request comes from `server.trusted_proxies`, because a proxy in front may speak HTTP/3.
- WebSocket and other `Upgrade` requests pass through, except upgrades to another version of HTTP (`h2c`): the header is dropped and the request is answered as usual, because requests inside such a tunnel would not be inspected. What is sent inside a WebSocket is not inspected either: only the request that opens it is. If there is a decision later to block the client or to send it to the tarpit, its open WebSockets and streams (server-sent events, gRPC, newline-delimited JSON) end within about a second. They do not for what its behaviour score alone would stop at the moment.
- A request target without a path (`GET x:http://app/.env`) is answered with 400. No HTTP client sends one.
- `proxy.h2c: true` accepts cleartext HTTP/2 on `server.listen`; it is off by default.

## TLS and ACME

Static certificates are chosen per handshake by SNI and key type. ACME support is **experimental**: the wiring is unit tested but has not yet been exercised end to end against a live certificate authority. With `tls.acme.enabled`, `golang.org/x/crypto/acme/autocert` obtains certificates for `tls.acme.domains` with the HTTP-01 challenge on `tls.acme.http_listen` (which also redirects other requests to HTTPS) and the TLS-ALPN-01 challenge on the TLS listener. Certificates are cached in `tls.acme.cache_dir`. `staging: true` uses the Let's Encrypt staging directory.

The TLS listener is wrapped by `identity.HelloCaptureListener` beneath `crypto/tls`; ClientHello fingerprinting hooks in there.

## Hot reload

Routes, upstreams, trusted proxies, inspection settings, body limit and timeouts, static certificates and the minimum TLS version reload without dropping connections. In-flight requests finish with the router they started with; new TLS handshakes use the new certificates. A static certificate that is renewed on disk (by certbot or cert-manager, for example) is loaded within a minute, without a reload; while the certificate and key do not fit, the previous pair stays in use. Listener addresses, `tls.enabled`, ACME settings, `proxy.h2c` and `proxy.redirect_http` need a restart, and Bindii logs a warning naming the keys.

## Embedding

```go
b, err := middleware.New(middleware.Options{
    ConfigPath:      "/etc/bindii/bindii.yaml", // or Config: &cfg
    UpstreamIsLocal: true,                      // the wrapped handler serves requests itself
})
if err != nil {
    log.Fatal(err)
}
defer b.Close(context.Background())

mux := http.NewServeMux()
srv := &http.Server{
    Addr:              ":8080",
    Handler:           b.Handler(mux),
    ReadHeaderTimeout: 5 * time.Second, // or a client can hold a connection for ever
    IdleTimeout:       2 * time.Minute,
}
srv.RegisterOnShutdown(b.Drain) // or Shutdown waits for tarpitted clients
srv.ListenAndServe()
```

The server and its connections are the application's, so what the standalone proxy does for them is up to it: Go sets no timeouts by itself, and nothing limits the number of connections (`server.max_connections`) or ends responses that nobody reads. A `WriteTimeout` ends those, but event streams, long downloads and Bindii's tarpit as well. Put the standalone proxy or another one in front if the application is on the internet.

`Handler` has the shape `func(http.Handler) http.Handler`, so it works with Chi (`r.Use(b.Handler)`) directly. The wrapped `http.ResponseWriter` keeps `http.Flusher`, `http.Hijacker` and `io.ReaderFrom`, and supports `http.ResponseController`.

Gin and Echo adapters live in separate Go modules so the core module does not pull in those frameworks:

```sh
go get github.com/jusso-dev/bindii/pkg/middleware/ginadapter   # or .../echoadapter
```

```go
import "github.com/jusso-dev/bindii/pkg/middleware/ginadapter"
r := gin.New()
r.Use(ginadapter.New(b))

import "github.com/jusso-dev/bindii/pkg/middleware/echoadapter"
e := echo.New()
e.Use(echoadapter.New(b))
```

Each adapter's `go.mod` pins the core module to a published version and also carries `replace github.com/jusso-dev/bindii => ../../..`, so in-repo builds use the working tree while consumers (who ignore `replace`) resolve the pinned version. CI builds each adapter with the `replace` removed to catch a broken pin. When the adapters need newer core APIs, bump the pin after the core change is on `main`. The adapters are released with module tags of their own (for example `pkg/middleware/ginadapter/v0.1.0`), once the core release they pin is tagged.

When `UpstreamIsLocal` is false, the wrapped handler is assumed to forward requests elsewhere, so forwarding headers from untrusted peers are removed before it runs.

## Performance

`BenchmarkEngineAllow` and `BenchmarkMiddlewareAllow` measure the pipeline fast path. `BenchmarkProxyAllow` proxies a GET to a local upstream and reports the added p50 and p99 latency against a direct request. On an Apple M-series host the fast path is about 230 ns and 7 allocations per request, with added p99 latency of about 0.2 ms, well inside the 2 ms target. Under concurrency, `test/bench/loadtest.sh` (oha, 32 connections, about 23k requests per second on the same host) measured added p50 of about 1.05 ms and added p99 of about 0.77 ms against a direct request. CI runs the benchmarks and the load test as a non-blocking job and uploads the results.
