# Safe rollout, allowlisting and automatic rollback

A behavioural firewall that blocks the wrong people is worse than none. Bindii therefore starts in shadow mode, can enforce on a stable subset of clients first, exempts verified good clients, and rolls itself back to shadow if enforcement suddenly spikes.

## Rollout modes

```yaml
mode: shadow                 # shadow | canary | enforce
rollout:
  canary_percent: 5          # used when mode: canary
  canary_key: correlation    # ip | correlation | session
  canary_salt_rotation: 24h
  min_shadow_period: 72h
```

- **shadow** (the default): scores, scenario matches and would-be decisions are computed and logged with `shadow: true`, but nothing is enforced. The only exception is an explicit manual decision marked `enforce_in_shadow` (see [decisions.md](decisions.md)). Decoys are still served (serving fake content blocks no one) unless `deception.shadow_serve_decoys` is off.
- **canary**: enforcement applies to a stable subset of clients. Bindii computes an HMAC of the client's `canary_key` under a salt, maps it to a bucket from 0 to 99, and enforces when the bucket is below `canary_percent`. Everyone else is treated as shadow. The same client always lands in the same bucket, so it never flaps between enforced and shadow.
- **enforce**: enforcement applies to everyone except allowlisted clients.

Decisions created while Bindii is in shadow mode or forced shadow, or in canary mode for clients outside the canary buckets, are stored as shadow decisions. They are reported but never enforced, so switching to enforce (or resuming after a rollback) does not immediately act on clients flagged earlier.

### Canary keys and salt rotation

| `canary_key` | Bucketed by | Notes |
| --- | --- | --- |
| `correlation` | Correlation key (TLS, HTTP/2 and header fingerprints) | Default. Common browser fingerprints are flagged `common` and fall back to the IP |
| `ip` | Client IP, or the /64 of a public IPv6 address | Clients behind one NAT share a bucket |
| `session` | Salted hash of the session cookie or `Authorization` header | Falls back to the IP for requests without a session |

Canary selection is a rollout tool, not a security boundary. A client that can change its key can move between buckets:

- with `session`, by dropping or rotating its session;
- with `correlation`, by shaping its fingerprints.

For adversarial traffic, prefer `ip` or `correlation`. When bouncers enforce decisions (see [decisions.md](decisions.md)), use `ip`: bouncers act on addresses, and decisions are bucketed by their own key, so only with `ip` do the bouncers and L7 select the same canary clients. Either way, canary limits who is enforced while you gain confidence.

The salt derives from the deployment secret (`correlation.secret`) and the rotation epoch: whole multiples of `canary_salt_rotation` since the Unix epoch, in UTC. Every replica therefore agrees on each client's bucket. When the salt rotates, buckets are reshuffled and some clients change between enforced and shadow. With the default 24 hours, rotation happens at 00:00 UTC. Choose a period that lines up with a quiet time for your traffic.

### Minimum shadow period

Bindii records how long it has run in shadow mode, in `state.data_dir/rollout.state.json`. Switching to canary or enforce before `min_shadow_period` of shadow data logs a warning. It is advice, not a block.

## The rollout gate

The gate is the last step of the pipeline. It runs after every detection stage and before any response action is applied:

```go
type Gate interface {
    Apply(rc *RequestContext, a Action) Action
    Mode() string
    ForcedShadow() bool
}
```

For each request with an enforcing intended action, the gate checks these in order:

1. An explicit manual decision marked `enforce_in_shadow` is always enforced, even for allowlisted clients, so an operator can block a compromised client inside an allowlisted range.
2. Other manual decisions are enforced in canary and enforce mode for every client: canary selection does not apply to them, and they stay active during forced shadow. Allowlists and shadow mode still apply to them.
3. Allowlists (CIDR, ASN, path, user agent with networks, verified crawler, Web Bot Auth) skip enforcement.
4. A stored shadow decision is only reported.
5. Shadow mode, then canary selection, then forced shadow.

Several stages may ask for an action on one request. When the strongest one is waived by these rules, the gate applies the strongest one that is not. An operator's `enforce_in_shadow` tarpit therefore still holds a client for which scoring asks for a block in shadow mode.

The outcome recorded is one of:

| Outcome | Meaning |
| --- | --- |
| `enforced` | The action was applied |
| `shadow` | Shadow mode, or a shadow decision from earlier |
| `canary_excluded` | Canary mode and the client is outside the canary buckets |
| `forced_shadow` | The rollback breaker has forced shadow |
| `allowlisted` | The client or path is allowlisted |
| `gate_error` | The gate failed internally. The action fails safe to shadow |

Both the intended and the applied action are recorded:

- every gated request logs a `rollout decision` line with `intended`, `applied`, `shadow`, `outcome`, `scenario` and `mode`. Like every line of the process log, at most 50 per second are written, so a scan cannot flood it (see [observability.md](observability.md), Process log);
- the `bindii_actions_total{intended,applied,outcome}` counter tracks the same.

`bindii_rollout_mode{mode}` and `bindii_rollback_active` expose the current state.

## Allowlisting

```yaml
allowlist:
  cidrs: ["192.0.2.0/24"]           # office egress, monitoring, partner APIs
  cidr_files: ["/etc/bindii/partners.txt"]
  asns: [64500]
  user_agents:
    - match: "UptimeMonitor/*"      # exact, or prefix when ending in *
      cidrs: ["198.51.100.0/28"]   # required
  paths: ["/healthz", "/readyz"]   # exact, or a prefix when ending in /
```

Manual decisions marked `enforce_in_shadow` still apply to allowlisted clients (see the precedence above). Allowlisted clients skip all other enforcement, but their detections are still recorded and appear in the rollout report as "allowlisted clients that would have been hit". That matters because an attacker may route through allowlisted infrastructure. What they do is kept apart from their fingerprint: visitors who have the browser of your scanner or uptime check are not held for it. This goes for clients allowlisted by address, ASN or user agent, and for verified crawlers and Web Bot Auth signers, but not for allowlisted paths.

Notes on each kind of allowlist:

- **Reloading:** all allowlists reload with the configuration. A CIDR file that fails to load keeps the previous allowlist and logs an error.
- **CIDR files:** one CIDR or address per line, with `#` comments allowed. A file may hold at most one million entries. Lookups are indexed by prefix length, so a large file does not slow requests down.
- **ASN allowlists:** set them with `asns` or with `asn_files` (one ASN per line, written `64500` or `AS64500`). They need ASN enrichment (`identity.geoip.asn_db`), a database that does not come with Bindii: without it they allow nobody, and Bindii logs a warning.
- **Paths:** `/` covers the whole site, not only the home page; `bindii config validate` warns about it. Paths are cleaned before matching, so neither `/status/../admin` nor `/status/..;/admin` (which some upstreams serve as `/admin`) matches a `/status/` prefix entry. It has to match however often an upstream may decode it, and a path with a `..` segment never matches, because servers disagree about where `/admin/..;/status/` leads. Nor does a path that begins with two slashes: `//status/admin` is `/status/admin` to some applications, and `/admin` to those that read it as an address with the host `status`, as `new URL(req.url, base)` does in Node. If your monitoring asks for `//healthz`, correct its address. Only the path counts, not the method or the query: do not list a path that is answered by an application which chooses the page by a parameter, as WordPress does with `?rest_route=` on any path.
- **User agents:** a user agent alone is trivially spoofed, so it is never enough. Every user agent entry must name the source networks it is trusted from.

### Verified crawlers

```yaml
allowlist:
  verified_bots:
    enabled: true
    providers: [google, bing, apple, duckduckgo]   # also: yandex, baidu
    cache_ttl: 24h
    dns_timeout: 1s
```

A client whose user agent claims to be a supported crawler is verified with forward-confirmed reverse DNS:

1. A reverse lookup of the IP must return a hostname under one of the provider's documented suffixes. For example:
   - Google: `.googlebot.com`, the only domain Googlebot uses. `.google.com` is excluded because it also covers fetchers that act for a visitor (`google-proxy-*`), and `.googleusercontent.com` because Google Cloud customer VMs have forward-confirming reverse DNS under it. Allowlist Google's published user-triggered fetcher ranges with `cidr_files` if you need them.
   - Bing: `.search.msn.com`
   - Apple: `.applebot.apple.com`
   - DuckDuckGo: `.duckduckgo.com`
2. A forward lookup of that hostname must return the same IP.

Lookups run in the background with the configured timeout, so requests never wait on DNS. Until a client is verified it is treated as unverified.

Results are cached:

- Confirmed answers are kept for `cache_ttl`. A rejection is confirmed when there is no PTR record, the suffix is wrong, or the forward lookup does not match.
- Transient failures (timeouts and resolver errors) are retried after a minute. They never replace a previous verified result.
- When an entry expires, the previous result stays in use while the new lookup runs, so a verified crawler is never briefly unverified.
- When the cache is full, unverified entries are evicted first, so a flood of spoofed crawler user agents cannot push real crawlers out.

At most 16 lookups run at once.

### Web Bot Auth

```yaml
allowlist:
  web_bot_auth:
    enabled: true
    trusted_directories:
      - https://signer.example/.well-known/http-message-signatures-directory
    authorities: [shop.example, "*.apps.example"]
    cache_ttl: 1h
    max_clock_skew: 1m
    max_validity: 24h
```

Bots that sign their requests with HTTP Message Signatures (RFC 9421), as profiled by the IETF Web Bot Auth drafts (implemented against draft-meunier-webbotauth-httpsig-protocol-02 and the architecture draft), are verified like this:

- **Headers:** the request carries `Signature-Input`, `Signature` and, usually, `Signature-Agent`. `Signature-Agent` is a dictionary whose members are `https` URLs. Members with a `type` other than `directory` (the default) or `jwks_uri` are skipped, and the legacy bare-string form is accepted.
- **Signature parameters:** the signature must carry `tag="web-bot-auth"` and both `created` and `expires`. `expires` may be at most `max_validity` after `created`; the default is 24 hours, as the drafts recommend, and it is configurable up to 168 hours. Both are checked with `max_clock_skew`. The `keyid` must be the key's JWK SHA-256 thumbprint (RFC 7638, and RFC 8037 for Ed25519).
- **Covered components:** these must include `@authority` or `@target-uri`. When `Signature-Agent` is sent, its member must be covered too.
- **Algorithms:** `ed25519` and `rsa-pss-sha512` are supported. `alg` is optional and must match the key when present.
- **Nonces:** `nonce` is optional, as in the drafts. When present, it is accepted only once within the signature's validity. Up to 100,000 live nonces are remembered; beyond that, the ones closest to expiry are forgotten first. Without a nonce, a captured signature can be replayed until it expires, but only for the signed authority. A replayed request is still inspected; it is only exempt from enforcement.
- **This site only:** `authorities` lists the host names this site is served under, without ports, and is required. A request whose `Host` is not among them is never verified. A bot signs the host it visits, but the client chooses the `Host` header the signature is checked against, so a signature the bot made for another site could otherwise be replayed here under that site's name.
- **Transport:** signatures on plain HTTP requests are refused. A request counts as HTTPS when it arrives over TLS, or when the client address came from a trusted proxy's forwarding header and the last `X-Forwarded-Proto` value (the one the nearest proxy set) is `https`. PROXY protocol alone does not count, because client headers pass through it untouched.
- **Request binding:** as in the drafts, a signature must cover the authority (`@authority` or `@target-uri`). One that covers only `@authority` applies to any path and method on that host until it expires. Bindii does not require more components, because conforming bots would then fail. A replayed signature exempts a request from enforcement only; the request is still inspected and recorded.

Keys come only from the operator's `trusted_directories`, never from a URL a request supplies, which prevents SSRF:

- Directory URLs must use HTTPS, one per host. They are fetched in the background at start-up and every `cache_ttl`, with a 10-second timeout, a 256 KiB size limit and no redirects.
- A `Signature-Agent` that names any other origin is rejected without a fetch.
- An unknown key id from a trusted directory triggers a refresh, rate limited to once a minute per directory.
- If a directory cannot be fetched, its keys are kept for up to twice `cache_ttl` and then dropped.
- If verification fails for any reason, the client is not allowlisted.

## Automatic rollback

```yaml
rollback:
  enabled: true
  window: 10m
  max_block_rate: 0.05             # share of requests that would be enforced, see below
  max_block_rate_multiplier: 5     # against the trailing 24 hour baseline
  min_requests: 1000
  cooldown: 1h
  auto_resume: false
  scenario_share: 0.8
```

The breaker tracks the would-be enforcement rate (challenge, tarpit and block) against total requests, in 10-second buckets. Would-be enforcement means what enforce mode would act on: every detection on a non-allowlisted client. The measure does not depend on the current mode or on forced shadow:

- **enforce:** it is the enforced rate.
- **canary:** it is an estimate of the rate that canary clients experience, so `max_block_rate` means the same thing in canary as in enforce.
- **shadow:** it builds the baseline.

The consequence for canary: a site whose detection rate is above `max_block_rate` trips in canary just as it would in enforce, even though only the canary share of clients is actually enforced. Canary cannot get past a detection rate that enforce would reject, which is intended: canary rehearses enforce on a sample. The alert includes the mode, the would-be rate, the baseline and `canary_percent`.

Because the measure is the same in every mode, the 24-hour baseline stays comparable when you promote from shadow to canary to enforce, and a promotion at a steady rate does not trip the breaker. While tripped, the rate shows what resuming would do.

Stored shadow decisions from an earlier shadow period are never enforced, so they count only while new decisions are themselves shadow decisions. Manual decisions are operator intent rather than detection behaviour, so they never count.

A client counts with at most ten requests in a `window` that would be stopped. What it sends beyond that counts neither as stopped nor as a request. Visitors who are stopped by mistake give up soon, and an attacker does not: without this, one that goes on for long enough would have everybody's protection switched off.

- **What a client is:** an IPv4 address, or a /48 of IPv6 addresses, because a home connection often has a /56 and anybody can get a /48.
- **Internal addresses count without a limit** when they connect directly. That may be a load balancer that `server.trusted_proxies` does not list, and then it is the address of everybody. A single attacker in your own network can therefore still trip the breaker. So that your visitors have their own addresses, list your load balancer in `server.trusted_proxies`, above all if it has a public address: the breaker would hardly notice that all of them are stopped.
- **Attacks from many addresses** can still trip the breaker, if they are many compared with the visitors: on a site with 10,000 requests in ten minutes, it takes more than fifty. Raise `max_block_rate` if you expect that.
- **The rate is lower than the share of stopped requests** if clients go on although they are stopped, such as programs that poll. It tells how many visitors are affected rather than how many requests.

The breaker is evaluated every 5 seconds. It trips when, over `window` and with at least `min_requests`, either of these holds. Requests that do not count because their client has had its ten are included in `min_requests` only where more than half of those that count are stopped, and at least `max_block_rate` times `min_requests` of them (50 by default):

- the would-be enforcement rate exceeds `max_block_rate`;
- the rate exceeds `max_block_rate_multiplier` times the trailing 24-hour baseline (the 24 hours before the window). This check needs at least an hour of traffic and `min_requests` in the baseline. It also applies only when the rate is above `max_block_rate / max_block_rate_multiplier`, so a site with almost no enforcement does not trip on a handful of blocks.

A spike right after a scenario update also trips the breaker. For one `window` after a reload adds or changes scenarios, the breaker trips if both of these hold:

- the updated scenarios account for more than `scenario_share` of would-be enforcement since the update;
- the rate is above half of either threshold.

Feed updates use the same path.

In shadow mode there is nothing to roll back, so the breaker never trips. In canary mode a trip forces the canary clients back to shadow.

When the breaker trips:

- Enforcement is forced to shadow. Manual decisions stay active.
- New decisions are recorded as shadow decisions.
- An error is logged, and an alert event `rollback_tripped` is emitted, which goes to the alert webhooks ([observability.md](observability.md)).
- `bindii_rollback_active` is set to 1.
- The state is saved to `state.data_dir/rollout.state.json`, so a restart does not silently clear it.

Buckets recorded while tripped are kept out of the baseline, so the spike does not become the new normal.

Recovery:

- **Operator:** `bindii rollout resume`. The rates restart from a fresh window, so the spike that caused the trip cannot immediately trip the breaker again. If nothing has changed, it does trip again.
- **Automatic:** only with `auto_resume: true`, after `cooldown`, and only when the window holds at least `min_requests` and its rate is below half of both thresholds. This hysteresis stops the breaker flapping. If the clients that are stopped keep sending requests all the time, the rate is low although they are still affected (see above), so it can resume too early; it then trips again. A quiet period or a restart is not evidence of recovery, so it never resumes automatically.

## Commands

```
bindii rollout status [--json]
bindii rollout report [--json]
bindii rollout resume [--wait 15s]
```

These commands work on the daemon's state directory (`state.data_dir`), so run them as a user who can read and write it.

- **`status`** shows the mode, the rollback state and reason, and how long shadow data has been collected.
- **`report`** summarises would-be actions since the daemon started recording. The daemon saves the report every minute and carries it over restarts. It includes:
  - would-be actions by outcome, action and scenario;
  - the top affected IPs, ASNs, paths and user agents;
  - allowlisted clients that would have been hit;
  - possible false positives: clients that would have been enforced and afterwards completed at least 10 successful requests, spanning at least a minute, with no detection firing. The report remembers 20,000 flagged clients. When that is full, those that have been quiet for a while make room, and count as flagged again if they come back.

  Use it to decide when to move from shadow to canary to enforce.
- **`resume`** asks the running daemon to clear forced shadow and waits for it to confirm. If the daemon does not confirm within `--wait`, the request is withdrawn, so a daemon started later does not resume with no operator present.

The report's `would_enforce` count excludes allowlisted clients, matching the breaker. Allowlisted hits are listed separately.

The embeddable middleware keeps rollout state in memory only, because an embedding process may not own a writable state directory. Use `Bindii.RolloutStatus()` and `Bindii.RolloutResume()` to inspect and clear a rollback.

## Fail-safe behaviour

The gate governs detection decisions. Two responses bypass it because they are not detections:

- requests with an unreadable body, which get `400`;
- the `inspection.fail_mode: closed` response when inspection is unavailable.

The `closed` response happens in every mode because the operator chose to fail closed.

- If the gate fails internally (for example it panics), the action is converted to shadow and the failure counts as an inspection error.
- An engine without a gate enforces only in `mode: enforce`. `canary` needs the gate's bucketing, so without it the engine treats canary as shadow.
