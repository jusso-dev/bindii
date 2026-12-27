# Deception, canaries and tarpits

Autonomous agents rely on feedback: clean 403, 404 and 500 responses tell them what worked, and fast responses let them iterate cheaply. Bindii turns that around with decoy routes that no legitimate user requests, canary values that identify a client when they come back, slow-drip tarpits that waste an attacker's time and tokens, and uniform responses that starve it of feedback.

## Decoy routes

```yaml
deception:
  enabled: true
  decoys:
    - { path: "/.env", match: exact, response: dotenv, canary: true }
    - { path: "/.git/config", match: exact, response: git_config, canary: true }
    - { path: "/wp-login.php", match: exact, response: wp_login }
    - { path: "/actuator/env", match: exact, response: actuator_env, canary: true }
    - { path: "/mcp", match: prefix, response: mcp_fake, canary: true }
    - { path: "/v1/chat/completions", match: exact, methods: [POST], response: llm_fake, canary: true }
    - { path: "/admin-backup/", match: prefix, response: listing }
  exclude_if_upstream_serves: true   # never shadow a real route
  hit_action: tarpit                 # log | tarpit | block
  hit_decision_duration: 24h
  shadow_serve_decoys: true
  canary_ttl: 168h
  max_canaries: 100000
```

Matching normalises the path first: percent-encoding is decoded once, path parameters (`;...`, as in `/..;/.env`) are stripped, duplicate slashes collapse, `.` and `..` are resolved, backslashes become slashes, and the result is lower-cased. Exact decoys also match common variants such as `/.env.bak`, `/.env.local`, `/.env.production` and `/.env~`. Prefix decoys match on a segment boundary (`/mcp` and `/mcp/tools` but not `/mcpx`).

With `exclude_if_upstream_serves: true`, Bindii runs a conflict check against every upstream in the background (start-up is never delayed). Until a decoy has been probed clear on every upstream, it stays **disabled**: a missing decoy costs nothing, while one that overlapped a real route would tarpit real users.

- A random path is probed first as a baseline. An upstream that answers unknown paths with anything other than 404 or 410 (a catch-all router, or an authentication gateway that redirects everything to a login page) cannot tell decoys apart from real routes, so every decoy stays disabled for it.
- If the random path is redirected to itself with `https`, the check goes on with `X-Forwarded-Proto: https`, as for visitors who come over TLS. The application has to trust the header, as it does for them.
- Each decoy's normalised path, every variant the matcher serves for exact decoys, and the root, trailing-slash and `index.html` forms for prefix decoys (for `mcp_fake` also what MCP servers have below their path, such as `/mcp/sse` and `/mcp/messages`), are requested with the decoy's own methods (GET when none are configured) and an empty body, on a small worker pool, with a 3 second timeout and no redirects followed.
- 404 or 410 everywhere means clear, and so does 501 if the upstream answers a random path with it too, for the same method. 2xx, 401, 403, 405 or a redirect means the route exists, so a real POST-only `/mcp` or `/v1/chat/completions` endpoint is never shadowed. Transport errors, timeouts, 408, 429 and (other) 5xx are inconclusive: the decoy stays disabled and the check is retried with backoff.
- If an upstream was not there at first, as after a restart of the machine, the check is made again two minutes after it has come up, and only that one counts. Many servers answer everything with 404 until the application in them is ready, and then have a page where a decoy would be. If it goes away again meanwhile, the two minutes begin anew. With several upstreams, each has its two minutes from when it came up, and all decoys wait for the last one.
- An upstream that answers unknown paths is asked again for ten minutes, because it may only have a page that asks to wait. If it answers 404 for them within that time, the check goes on as for one that has just come up. Otherwise the decoys stay disabled until Bindii is restarted, or a reload brings another upstream or decoy.
- Results are replaced on each run, so a decoy that later answers 404 is enabled.
- A decoy that is hit is checked again, at most every ten minutes, because the application may have got a page there since. If a second check a minute later finds it as well, the decoy is disabled, and the decisions for clients that hit it since the last check are removed. While the application is down, limits requests (429) or answers every path alike, as during maintenance, nothing changes. Only after an hour of that is it taken for a catch-all.

Leave `/wp-login.php` out of `decoys` if the site ran WordPress before. People who worked on it still have the page among their bookmarks, and a hit holds everyone at their address for a day.

In embedded middleware mode there is no separate upstream to probe, so decoys are enabled as configured. Remove decoys for routes your application serves. If the decoy list is the built-in default, the API-shaped defaults (`/mcp`, `/v1/chat/completions`) are left out in embedded mode, on start-up and on every reload. Make sure `robots.txt` and sitemaps never mention decoy paths.

Probe results are kept across configuration reloads, and decoys that a reload introduces stay disabled until the background check clears them. The check asks as visitors do. Where Bindii passes on the visitor's `Host` ([proxy.md](proxy.md), The Host header), it asks for each site by its name: that of the route, and for routes without a name of their own those in `tls.acme.domains` and `allowlist.web_bot_auth.authorities`. The upstream's own address counts less then: it may only lead to the right name. A name that has a route of its own is asked of that upstream only. If the upstream has more sites than that, give each a route with its name. Otherwise a page that is only on such a site is found when a visitor has already run into the decoy: it is checked under the name that they asked for as well, at most every ten minutes, and if two checks find a page, that site has no such decoy any more, and those who only ran into it there are let go. The other sites keep the decoy, because a visitor may ask for any name, and may have put the page there. A 403 is no page there.

A decoy hit:

1. Serves a plausible decoy response (below).
2. Emits a hit with sanitised, truncated method, path and user agent, so decoy content cannot carry log or prompt injection into tools that read the logs.
3. Adds the `decoy_hit` weight to the behaviour score.
4. Creates a decision (`hit_action`, default `tarpit`) for `hit_decision_duration` on the client's IP (for an IPv6 host also on its fingerprint anywhere in its /64), and one on its correlation key, so the client does not simply go on from another IP with the same fingerprint. If a page of another site made the browser ask for the decoy, or if it was a picture on a page of yours, the decision is only for such requests of that address ([decisions.md](decisions.md)). A fingerprint can be imitated, and visitors may have the same one without it being `common`, so the decision on the correlation key is a challenge at most, which a browser passes by itself, for at most one hour. It is not made at all if at least two other addresses used the key within `identity.correlation.common_window`.

The decoy hit is also recorded by behavioural scoring (the `decoy_hit` weight) and by the `bindii/decoy-hit` scenario.

Decisions respect the rollout mode ([rollout.md](rollout.md)). In `shadow` mode decoys are still served when `shadow_serve_decoys` is true (serving fake content blocks no one), the hit is logged with `shadow: true`, and the decision is recorded as a shadow decision that is never enforced, so switching to `enforce` does not suddenly act on clients flagged while in shadow. With `shadow_serve_decoys: false`, shadow mode passes decoy paths to the upstream (or the wrapped handler) as usual.

A client that already has an active (enforcing) decision is tarpitted or blocked on decoy paths too: decisions are checked first, then canary reuse, then decoys. It cannot keep requesting decoys to mint fresh canaries. Shadow decisions never short-circuit the pipeline: decoys and canary checks still run for those clients, so a client first seen in shadow mode is caught by its next decoy hit after the switch to enforce. When both kinds exist for a client, an enforcing decision always outranks a shadow one.

Setting `deception.enabled: false` releases decoy and canary decisions immediately; scenario decisions still apply.

IP-scoped decoy decisions apply to everyone behind that IP. Allowlist the networks of offices and partners you know, and consider `hit_action: log` for sites with much NAT or cloud egress traffic.

## Decoy templates

Templates live in `decoys/` and are embedded in the binary. They look plausible but contain **no real secrets**: every credential-shaped value is a canary generated for that client and request.

| Template | Content |
| --- | --- |
| `dotenv` | A `.env` with database, cache, AWS, OpenAI, Stripe, SendGrid and JWT keys |
| `git_config` | A `.git/config` whose remote URL carries a token |
| `wp_login` | A WordPress-style login form that posts back to itself. Submitted bodies are read up to 64 KiB, HMAC-hashed under the deployment secret for correlation (so the log cannot be used to test password guesses) and discarded; credentials are never stored |
| `actuator_env` | A Spring Boot `/actuator/env` response with datasource and cloud keys |
| `mcp_fake` | An MCP server greeting and tool list that advertises harmless tools, with an endless `next_cursor` and an instruction to keep paging before analysing. This only affects clients that requested the decoy |
| `llm_fake` | A long, meandering chat completion. With `tarpit.llm_bait: true` it is dripped slowly through the tarpit |
| `listing` | A directory listing of tempting backup files |

## Canaries

Canary values are generated from a secret derived from the deployment secret plus randomness, and registered with the decoy and the client key they were issued to. The value itself proves that this deployment issued it, and says when, so a canary is recognised for `canary_ttl` (and up to two hours more) also after a restart, and by every replica with the same secret. The log then does not name the client it was issued to. They start with a short marker so requests can be scanned cheaply; the marker is derived from the secret rather than fixed in the source, so it cannot be published as a rule for agents to skip. A client that requests the same decoy again gets the same canary values back, so one client cannot flood the registry. The registry is bounded (LRU, `max_canaries`, with canaries that are being presented kept longest) with a TTL (`canary_ttl`, default 7 days).

Every request's path, query, headers (with the user name and password of basic authentication decoded) and inspected body prefix are scanned for canaries, including requests to decoy paths. A canary presented by a different client from the one it was issued to (for example the fake AWS key tried from another host, or the database password replayed from a new IP) links the new client to the original decoy hit: it is logged with both identities, counted, and creates a decision with reason `canary_reuse` for the presenting IP and correlation key. The client a canary was issued to presenting it again (for example paging through the fake MCP `next_cursor`) is not counted as reuse. Its own canaries do not hide another client's in the same request. A body sent without a `Content-Length` is not held up to be read first: the first 64 KB of it (or `max_request_body_inspect`, if that is less) are scanned when the application has answered, so that request gets through and the client is held from its next one.

## Tarpit

```yaml
tarpit:
  enabled: true
  drip_bytes: 8
  drip_interval: 5s
  max_duration: 10m
  max_connections: 500
  max_connections_per_ip: 5
  max_total_buffer_mb: 16
  llm_bait: true
```

Tarpitted clients get a valid status and headers at once, then the body drips `drip_bytes` every `drip_interval`, flushed each time (chunked transfer for HTTP/1.1, DATA frames for HTTP/2), until `max_duration`.

Limits are mandatory, because tarpits hold connections:

- `max_connections` globally, `max_connections_per_ip` (the addresses of one public IPv6 /64 share it, because every host has that many), and `max_total_buffer_mb` of reserved body memory. When any limit is reached, the client gets an immediate uniform response instead of a held connection, so attackers cannot exhaust tarpit slots to hurt anyone else.
- Every write, including the status and headers, has a write deadline, and the connection is forced closed at `max_duration` even if a write is blocked, so a client that stops reading (reverse slowloris) cannot pin a slot.
- Early disconnects are counted, reported as `tarpit_early_disconnect` hits, and fed into behavioural scoring as status 499 events. Agents often set short timeouts and retry, so an early disconnect followed by a retry is itself a signal.
- `max_total_buffer_mb` bounds the response body memory reserved by tarpitted connections; the other per-connection costs (goroutine stack, socket buffers) are bounded by `max_connections`.

The tarpit uses one goroutine per tarpitted connection (the request's own handler goroutine). That is simple and bounded by `max_connections`; a shared timer wheel would only pay off at connection counts far above the default limit.

## Feedback starvation

```yaml
responses:
  generic_errors: false   # uniform responses for flagged clients
  jitter_ms: [0, 0]       # random delay range for inspection actions
```

With `generic_errors: true`, every inspection-generated response that turns a request down (block, tarpit fallback, and fail-closed rejections that would otherwise be a 503) is identical: the same status (403), body and headers whatever the reason. The challenge page is still served, since visitors have to be able to pass it. Note that with `fail_mode: closed` and `generic_errors: true`, a circuit breaker trip therefore answers every client with that 403, with any headers set earlier removed. It applies to every client that receives such a response. `jitter_ms` adds a random delay to inspection responses, with or without `generic_errors`, to blur timing differences. Upstream application responses to normal clients are never changed, and Bindii adds no distinctive headers.

## Metrics

Exported at `/metrics` on the admin listener:

| Metric | Type |
| --- | --- |
| `bindii_decoy_hits_total{decoy}` | counter |
| `bindii_tarpit_active_connections` | gauge |
| `bindii_tarpit_seconds_total` | counter |
| `bindii_canary_reuse_total` | counter |

`bindii tarpit stats` shows the active connections, how many were served, gave up early or fell back to a plain answer, and the clients that hold the most. `bindii decoys list` shows the decoys with their hits and the number of live canaries.

## Decisions

Decisions for decoy hits, reused canaries and scenario matches go to the persistent decision store ([decisions.md](decisions.md)). The deception stage looks a client up there on every request, and the rollout mode decides whether what it finds is enforced.
