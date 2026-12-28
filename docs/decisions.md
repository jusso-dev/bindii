# Decisions, the Decision API and bouncers

Bindii separates deciding from enforcing:

- **Deciding.** Detections become **decisions** in the decision store. Detections come from scoring, scenarios, decoys and canaries, and later feeds and collaboration; operators can also add decisions manually.
- **Enforcing.** Bindii's own L7 action engine enforces decisions in the proxy or middleware. **Bouncers** enforce them elsewhere: in the kernel firewall, in a reverse proxy you already run, or at a CDN or cloud WAF.

## Decisions

```json
{
  "id": 91,
  "scope": "ip",
  "value": "203.0.113.7",
  "action": "block",
  "scenario": "bindii/decoy-hit",
  "reason": "decoy_hit",
  "origin": "decoy",
  "shadow": false,
  "created_at": "2026-12-21T03:00:00Z",
  "expires_at": "2026-12-21T04:00:00Z"
}
```

| Field | Values |
| --- | --- |
| `scope` | `ip`, `cidr`, `correlation`, `session`, `ja4`, `asn`, `client` |
| `action` | `log`, `challenge`, `tarpit`, `block` |
| `origin` | `scoring`, `scenario`, `decoy`, `feed`, `manual`, `collab` |
| `shadow` | recorded but never enforced (shadow mode, forced shadow, clients outside a canary, allowlisted clients) |
| `enforce_in_shadow` | manual decisions only. Enforced in shadow mode and for allowlisted clients too |
| `exempt`, `except` | allowlist resolution for bouncers (see below) |

The value of a `client` decision is an address, `|` and a correlation key: one fingerprint at one address, or anywhere in one public IPv6 /64 (`203.0.113.9|a1b2c3d4e5f60718`, `2001:db8:7:7::/64|a1b2c3d4e5f60718`). It holds one client without holding everyone at its address, or everyone with its browser. With `embedded` in place of the key (`203.0.113.9|embedded`), the decision is for what pages of other sites make browsers at the address send, such as pictures and frames. Anybody can put a picture with the address of a decoy on a page, and its visitors must be able to use your site all the same. With `pictures`, it is for the pictures, sounds and videos that browsers at the address ask for on pages of your own site, where others may have written something: if one of them was a decoy or a secret file, nothing else is held.

Manual decisions apply to every client (no canary selection) and stay active during forced shadow, both at L7 and at the bouncers. In shadow mode and for allowlisted clients they apply only with `enforce_in_shadow`.

The store follows these rules:

- **Persistence:** decisions are kept in SQLite (`state.data_dir/decisions.db`, mode 0600, pure Go, no cgo) and restored on start. Two processes on one machine may use the same directory for a while, such as the old and the new container of an upgrade. Each applies what was stored when it started and its own decisions, and both sets are restored later. SQLite does not support this across machines, over a network file system. The hot path never waits on disk: changes are written in batches in the background, and lookups use an in-memory index. If the database cannot be opened, `inspection.fail_mode` decides whether Bindii starts without it ([operator-guide.md](operator-guide.md), Damaged state). With 100,000 active decisions, a lookup checks every client scope (IP, every CIDR length present, correlation, session, JA4 and ASN) in about 115 ns.
- **Deduplication:** a new decision with the same scope, value and action extends the existing one rather than adding another. An enforcing decision upgrades a shadow one, taking its own expiry, and is never downgraded by a later shadow decision. Decisions from feeds and decoys are kept apart, because they can be withdrawn on their own: when a feed drops an entry, or deception is switched off, only its own decision goes.
- **Expiry:** a sweeper removes expired decisions every second and streams delete deltas.
- **Priority when several match:** enforcing beats shadow; enforcing actions (challenge, tarpit, block) beat log, so a manual log decision never hides an automatic block; then manual beats automatic; then block > tarpit > challenge; then `enforce_in_shadow`; then the later expiry. Allowlists override all enforcement except `enforce_in_shadow` decisions (see [rollout.md](rollout.md)).
- **Operator takeover:** a manual decision with the same scope, value and action as one from a scenario or scoring takes it over. It becomes manual, so it is never evicted and stays enforced during forced shadow.
- **CIDR limits:** an IPv4-mapped prefix must be at least /96. Automatic CIDR decisions must be at least /16 (IPv4) or /32 (IPv6), and manual ones at least /8 or /16, so one decision cannot block a whole address family.
- **Cap:** `decision_api.max_decisions` (default 200,000) bounds active decisions. When the store is full:
  - feed decisions with the shortest remaining expiry are evicted first, then collaboration decisions, then other automatic ones;
  - manual decisions are never evicted;
  - a decision is never evicted to make room for one from a lower tier.
- **Allowlisted clients:** bouncers cannot consult the allowlist, so the store resolves it for them (for every decision except `enforce_in_shadow` ones):
  - Decisions on allowlisted IPs or ASNs, and CIDR decisions that lie inside an allowlisted network, are marked `exempt` and withheld from bouncers.
  - The store cannot map an address to its ASN, see a client's user agent, or know about verified crawlers and Web Bot Auth signers in advance. So when the gate allowlists a client for one of these reasons, it remembers the address for 24 hours (refreshed while the client keeps coming), and decisions on it become exempt too. CIDR allowlist entries need no remembering, because the store applies them directly, so removing one takes effect at once.
    - Remembering is per address. On a shared address (NAT, shared egress), an allowlisted monitoring agent or signed bot exempts that address at the bouncers for everyone behind it. L7 still enforces against the other clients.
    - Remembered addresses are saved with the rollout state and survive restarts.
    - When an entry lapses, or is evicted (at most 100,000 entries), or the ASN (including ASN file contents), user agent, crawler or Web Bot Auth rules change, the affected decisions reach bouncers again. That includes changes made while Bindii was stopped.
    - Path rules allowlist requests, not clients, so they apply at L7 only.
    - An address is remembered only once a request has reached L7. A client already dropped by a firewall bouncer is learned when it reaches Bindii some other way, or when its decision expires.
  - An automatic decision on the /64 of one IPv6 host is exempt as a whole if one of its addresses is remembered, because the host may use another next time.
  - Any other CIDR decision that contains allowlisted networks or remembered addresses carries them in `except`, and bouncers block the CIDR minus those networks. Everyone else in the network stays blocked at L3/L4 and at the edge. At most 64 exceptions are kept per decision, the widest first, skipping any already inside a kept one. Narrower ones beyond that stay blocked at bouncers, but are still allowed at L7. Bindii logs a warning with the network then, at most once an hour for each.
  - At L7 these decisions stay in force, because the rollout gate skips allowlisted clients request by request. When the allowlist changes, stored decisions are re-checked in both directions: newly exempt ones are streamed to bouncers as deleted, and ones whose client left the allowlist are streamed as new.
- **Restarts:** decisions are restored on start. When more than `max_decisions` are stored, manual decisions are kept first, then automatic ones, then feed ones, longest-lived first, and the rest are deleted.

## Built-in L7 actions

In the proxy and the embeddable middleware, the decision lookup runs as the first pipeline stage. Its action then passes through the rollout gate, which applies shadow, canary, allowlists and forced shadow:

- **log:** pass through and record.
- **challenge:** a lightweight proof-of-work page (see below).
- **tarpit:** the adaptive tarpit (see [deception.md](deception.md)).
- **block:** `403` with a generic body (or the uniform response when `responses.generic_errors` is on).

What a client has open when the decision comes, a WebSocket or an event stream, ends within about a second if it is blocked or sent to the tarpit. A challenge does not end it.

### The challenge

```yaml
challenge:
  difficulty: 16           # leading zero bits, 8 to 24
  pass_duration: 1h
  cookie_name: __bindii_pass
```

The challenge page is served with status 403 and is fully self-contained: no third-party CAPTCHA, no external resources, and a strict Content Security Policy that allows only its own inline script, by hash. It works like this:

1. The page carries a nonce signed with the deployment secret and bound to the client (see 3), valid for five minutes.
2. The browser's JavaScript finds a counter whose SHA-256 over the nonce and counter has the configured number of leading zero bits. At the default 16 bits that is about 65,000 hashes, well under a second, and the page submits itself. Browsers offer their own SHA-256 only on pages that come over HTTPS; on others the page computes it in JavaScript, which takes a little longer.
3. Bindii verifies the solution without any stored state and sets a pass cookie (HttpOnly, SameSite=Lax, and Secure over HTTPS) bound to the same client: its address (an IPv6 host's /64), and the TLS ciphers it offers or, without TLS, the kind and version of its browser. All connections of a browser have these in common, also the one for a WebSocket. Bindii also remembers who has passed, up to 100,000 clients. A page may use an API on another host, which does not get the cookie, and a CORS preflight never has one.
4. The browser returns to the original page. Only same-site relative paths are accepted as return targets.

A valid pass lets the client through challenge decisions for `pass_duration`. Tarpit and block decisions still apply: when a client with a pass matches both a challenge and a block, the block is enforced.

**What it does not stop:** the challenge tells scripts from browsers, not people from machines. An agent that drives a real browser passes it like a person, and a script that is written for it computes the answer in a moment. Either can go on for `pass_duration` with what is only challenged. Five of the bundled scenarios ask for no more, because ordinary people and programs can match them as well: `agentic-rapid-enumeration`, `agentic-error-feedback-chase`, `credential-guessing`, `credential-batch` and `mcp-endpoint-recon`. If your site has no large networks among its visitors, hold their matches in the tarpit instead:

```yaml
scenarios:
  overrides:
    bindii/credential-guessing: { decision: { action: tarpit } }
```

A decision can also come while someone is using a page. The scripts of that page then get the challenge for the data they ask for, and cannot solve it: the page has to be loaded again. So that they can tell, the response has the header `Bindii-Challenge: required`. An application that loads its data with scripts should look for it, once in the place where it handles errors:

```js
const response = await fetch("/api/orders");
if (response.headers.has("Bindii-Challenge") && Date.now() - (sessionStorage.reloaded ?? 0) > 60000) {
  sessionStorage.reloaded = Date.now();
  location.reload();
}
```

The browser passes the challenge in a moment and returns to the same address. The time keeps the page from loading itself again and again if it is not challenged itself, because it is allowlisted or comes from a service worker. Save what the user has typed first, if there is anything.

Accessibility:

- **Screen readers:** the page announces its status through a live region (`role="status"`), uses plain text and a large default font, and needs no interaction.
- **No JavaScript:** clients without JavaScript see an explanation in `<noscript>`.
- **Reduce challenges for known groups:** for people who rely on browsers without JavaScript, prefer `tarpit` or `block` for automated traffic and keep `challenge` for ambiguous cases, or allowlist known assistive services by network.
- **Difficulty:** lower `difficulty` for slow devices. Each extra bit doubles the work.

## The local Decision API

The Decision API is served on `server.admin_listen`. That address is loopback by default; a non-loopback address requires `admin.allow_remote` and admin TLS.

```yaml
decision_api:
  enabled: true
  stream_keepalive: 15s
  max_bouncers: 100
  max_decisions: 200000
  max_streams: 200
```

| Method | Path | Permission | Purpose |
| --- | --- | --- | --- |
| POST | `/v1/auth/token` | read | Exchange a key for a 15 minute token. A token cannot be exchanged for another |
| GET | `/v1/decisions?scopes=ip,cidr&origins=...&startup=true` | read | Snapshot of active decisions, with the cursor to stream from |
| GET | `/v1/decisions?since=<cursor>` | read | Changes after a cursor (`410` with `"resync": true` when the cursor is too old) |
| GET | `/v1/decisions/stream` | read | Server-sent events: `snapshot` (with `startup=true`), `delta` and `resync`. Ends after 30 minutes at the latest; connect again with `Last-Event-ID` |
| POST | `/v1/decisions` | write | Add a manual decision |
| DELETE | `/v1/decisions/{id}` | write | Delete a decision |
| GET | `/v1/heartbeat` | read | Liveness and the current cursor |

Delta payload:

```json
{
  "cursor": 184223,
  "new": [{"id": 91, "scope": "ip", "value": "203.0.113.7", "action": "block", "expires_at": "2026-12-21T04:00:00Z"}],
  "deleted": [{"id": 80, "scope": "ip", "value": "198.51.100.4"}]
}
```

Notes on what bouncers receive and how the stream behaves:

- **What is streamed:** bouncers receive only decisions that are enforced now and are not exempt. In shadow mode that means `enforce_in_shadow` decisions only. During forced shadow (an automatic rollback) it means manual decisions only.
- **Events:** with `startup=true` the first event is `snapshot`, carrying every active decision. When resuming with a cursor, the first event is `cursor`, which carries only the position. After that come `delta` events, each listing a decision at most once with its latest state, and `resync` when the client must fetch a new snapshot.
- **Mode changes:** when the mode changes, decisions that stop being enforced are streamed as deleted, and those that become enforced again are streamed as new. Bouncers therefore follow shadow mode and rollback without any extra logic.
- **Seeing shadow decisions:** `include_shadow=true` shows every decision, also those not enforced now because of shadow mode, a rollback or the allowlist. It is for displays. A bouncer must not use it, because the stream does not tell it when enforcement stops.
- **Cursors:** each SSE event's `id` is the cursor. A client reconnecting with `Last-Event-ID` receives every change it missed, as long as it falls within the last 100,000 changes. Otherwise it gets `410` or a `resync` event and fetches a fresh snapshot.
- **Restarts:** a cursor carries a boot number, recorded in the database before serving. A new database starts at a random number, so a cursor from a lost one is not taken for its own. After a restart, every cursor from the previous run is older than the new run's history, so a reconnecting bouncer always resynchronises. It can never silently skip changes. History is kept in a fixed circular buffer, so writes stay constant-time however long Bindii runs.

Add a manual decision:

```sh
curl -sS -H "Authorization: Bearer $BINDII_ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"scope":"ip","value":"203.0.113.7","action":"block","duration":"4h","reason":"abuse report 1234"}' \
  http://127.0.0.1:9876/v1/decisions
```

`enforce_in_shadow: true` makes the decision apply in shadow mode, during forced shadow and to allowlisted clients.

### Keys

```sh
bindii bouncers add nginx-edge                # read key for a bouncer, shown once
bindii bouncers add ops-console --perm write  # can add and delete decisions
bindii bouncers list
bindii bouncers delete nginx-edge
```

- **Storage:** keys are 256-bit random values with a `bdk_` prefix. Only their SHA-256 hash is stored, which is appropriate for high-entropy keys. Slow password hashing exists to protect guessable secrets, and these are not guessable.
- **Changes take effect quickly:** keys the CLI adds or revokes take effect in the running daemon within a second, and that includes tokens issued from a revoked key. A token is bound to its key, so deleting a name and adding it again does not revive old tokens. Open streams of a revoked key end at the next keepalive. A client that stops reading loses its stream after two.
- **Failed attempts:** authentication failures are counted per client address. After 10 failures in 5 minutes, unauthenticated attempts from that address are refused for 5 minutes. A valid key still works, so on a loopback-only API one bouncer with a stale key cannot lock out the others. Keys are 256-bit random values, so the lockout limits noise and load, not guessing.
- **Audit:** manual changes (decision add and delete, key add and delete) are recorded in the audit table of the decision database, with the actor and the remote address.

## Bouncers

Every bouncer uses the shared client in [`pkg/client`](../pkg/client). Third-party bouncers can use it too. The client:

- fetches a startup snapshot, then follows the SSE stream with automatic reconnect (exponential backoff with jitter) and `Last-Event-ID`;
- resynchronises in full every 10 minutes to repair drift;
- caches decisions on disk (mode 0600), so enforcement survives restarts of Bindii or of the bouncer;
- **fails open by default:** while Bindii is unreachable it keeps the last known decisions until they expire. `bindii-bouncer-http --fail-closed` denies everything once the API has been unreachable for three resync intervals. That interval is counted from start-up too, so a fail-closed bouncer does not deny everything while Bindii is still starting.

Common flags:

- `--api` (env `BINDII_API_URL`, default `http://127.0.0.1:9876`).
- `--key-file` (env `BINDII_API_KEY_FILE`, mode 0600 required), or `BINDII_API_KEY`.
- `--ca-cert` for a private CA. TLS verification is always on.
- `--cache` for the decision cache file.

### What bouncers enforce

By default a bouncer acts on `block` only, and **nothing that comes with Bindii blocks**: its scenarios and decoys ask for `tarpit` and `challenge`, which Bindii itself applies to the requests that it gets. So with the defaults a bouncer enforces your own `block` decisions, those of feeds, and those of scenarios that you have changed. It logs a warning if decisions exist and it enforces none of them.

To have it deny whom Bindii holds, start it with `--actions block,tarpit`:

- **At an HTTP proxy or CDN** that is much the same for the client: no pages, instead of very slow ones. Bindii does not see them any more, so its tarpit and decoys learn nothing further.
- **In the firewall** it goes further. Everything from the address is dropped, such as SSH and mail, and for everybody who shares it: a decoy hit holds an address for 24 hours, and an office or a mobile network may be behind it. Shorten the decisions first (`scenarios.overrides`, `deception.hit_decision_duration`), or leave this to Bindii.
- `challenge` is for people who may be mistaken for an attacker. They can pass it at Bindii and not at a bouncer, so do not add it without a reason.

### bindii-bouncer-nft (L3/L4)

```sh
sudo bindii-bouncer-nft --key-file /etc/bindii/nft.key
sudo bindii-bouncer-nft --uninstall   # removes its table and nothing else
```

The nftables backend works like this:

- **Its own table:** it maintains `table inet bindii` with four sets: `blocked_v4` and `blocked_v6` hold addresses, and `blocked_v4_nets` and `blocked_v6_nets` are interval sets for CIDRs. A drop chain hooks input and forward at priority -10. It never touches rules outside its own table.
- **Timeouts:** every element carries the decision's remaining lifetime as its timeout, so blocks expire in the kernel even if the bouncer dies. Extending a decision refreshes the timeout.
- **Overlaps:** a prefix covered by a wider blocked prefix is not inserted (the wider one blocks it). It reappears, in the same transaction, when the wider one is removed, and on a timer when the wider one expires first. Interval sets never hold overlapping elements, so every removal is exact.
- **No fail-open gap:** setup never deletes the table, so on a restart existing elements keep blocking until the first snapshot. A snapshot flushes and reloads the sets in one atomic transaction. A delta changes only the affected elements, also in one transaction (removals and additions together). If an incremental update fails, the sets are reloaded in full.
- **Flushed by others:** a configuration for nftables usually begins with `flush ruleset`, so loading it again takes the bouncer's table away as well. The bouncer makes it again with the next change of a decision, and at the latest when it resynchronises (`--resync`, ten minutes by default). To close that gap at once, restart the bouncer afterwards.
- **Validation:** every address and CIDR is validated before insertion. CIDRs shorter than /16 (IPv4) or /32 (IPv6) are refused unless `--allow-broad-cidrs` is set.
- **Scope:** only decisions on `ip` and `cidr` scopes are enforced, and only `block` unless `--actions` says otherwise.
- **Where it works:** the kernel sees the address that a packet comes from. Behind a load balancer, a CDN or another proxy that is the address of that, whatever `X-Forwarded-For` says, so nobody is blocked there. Run the bouncer where the visitors connect, or use the one for your load balancer or CDN. Load balancers that pass packets on with the address of the client are fine.
- **Privileges:** it needs `CAP_NET_ADMIN`.

Where nftables is unavailable, it falls back to ipset plus iptables/ip6tables:

- it uses the ipsets `bindii-v4`, `bindii-v4-nets`, `bindii-v6` and `bindii-v6-nets`, with timeouts, for up to 1,048,576 entries each. ipset accepts timeouts of about 24 days at most, so longer decisions are renewed by the regular resync. A snapshot rebuilds each set in a temporary set and swaps it in atomically;
- it adds a `BINDII` chain and one jump rule in `INPUT` and `FORWARD`. Missing rules are added at the start and with each resync, for example after `iptables-restore`, and the chain is never flushed, so a restart leaves no gap;
- uninstall removes exactly those.

A hardened systemd unit is in [deploy/systemd/bindii-bouncer-nft.service](../deploy/systemd/bindii-bouncer-nft.service); the `.deb` and `.rpm` packages install it (disabled). A container image, `ghcr.io/jusso-dev/bindii-bouncer-nft`, is described in [operator-guide.md](operator-guide.md).

### bindii-bouncer-http (Nginx, Caddy, Traefik)

```sh
bindii-bouncer-http --key-file /etc/bindii/http.key --listen 127.0.0.1:8081 \
  --trusted-proxies 127.0.0.1/32,::1/128
```

`GET /check` returns 200 (allow) or 403 (deny) for the client address:

- **Client address:** it reads `X-Forwarded-For`, but only from `--trusted-proxies`. The header is read right to left, skipping trusted proxies, so entries a client supplies itself are ignored. An address may carry a port. If a trusted proxy's header cannot be read, the bouncer logs an error and allows the request, or denies it with `--fail-closed`. `X-Real-IP` is not read by default, because Traefik ForwardAuth passes client headers through unchanged. Enable it with `--headers X-Real-IP,X-Forwarded-For` only when every proxy in front overwrites it, as the Nginx and Caddy examples below do.
- **Behind a proxy that it does not know:** list the address the proxy has as the bouncer sees it, such as `172.18.0.0/16` for one in another container. Otherwise the proxy's own address is checked for everybody, and nobody is denied. The bouncer warns about that, and about a proxy that sends no client address.
- **Actions:** by default only `block` decisions deny; use `--actions block,tarpit` to deny more ([What bouncers enforce](#what-bouncers-enforce)).
- **Health:** `GET /healthz` reports health. With `--fail-closed` it returns 503 when Bindii has been unreachable.

Nginx (`auth_request`):

```nginx
location = /_bindii_check {
    internal;
    proxy_pass http://127.0.0.1:8081/check;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Forwarded-For $remote_addr;  # overwrite, never pass the client's
}
location / {
    auth_request /_bindii_check;
    error_page 403 = @blocked;
    proxy_pass http://app;
}
location @blocked { return 403; }
```

Caddy (`forward_auth`):

```caddy
example.com {
    forward_auth 127.0.0.1:8081 {
        uri /check
        header_up X-Forwarded-For {remote_host}
    }
    reverse_proxy app:3000
}
```

Traefik (ForwardAuth middleware). Traefik sets `X-Forwarded-For` to the address it saw, and the bouncer reads the rightmost entry. Do not enable `X-Real-IP` on the bouncer, because Traefik passes client headers through to the check. When Traefik itself sits behind a load balancer, set `trustForwardHeader: true` and list the load balancer in the entrypoint's `forwardedHeaders.trustedIPs` and in the bouncer's `--trusted-proxies`. Traefik then appends to the load balancer's `X-Forwarded-For`, and the bouncer walks right to left past both:

```yaml
http:
  middlewares:
    bindii:
      forwardAuth:
        address: http://127.0.0.1:8081/check
  routers:
    app:
      rule: Host(`example.com`)
      middlewares: [bindii]
      service: app
```

### bindii-bouncer-cloud (Cloudflare and AWS WAF)

Cloud bouncers enforce only `block` decisions, unless `--actions` says otherwise, on `ip` and `cidr` scopes. L7 scopes (correlation, client, session, JA4) can only be enforced at L7.

Syncing works like this:

- **Batching:** changes are pushed at most every `--interval` (default 30 seconds).
- **Reconciliation:** the remote state is read and reconciled on every push, so manual drift is repaired. A full reconcile also runs at least every 10 minutes.
- **Errors and rate limits:** these back off exponentially, up to 15 minutes.
- **Limits:** when there are more addresses than the target accepts, the most recent decisions win.
- **Restarts:** the target is left alone until the first snapshot (or the decision cache) has been read, so a restart while Bindii is unreachable does not empty it.

Credentials come only from environment variables or 0600 files and are never logged.

**Cloudflare** syncs an account-level IP list using the Lists API:

```sh
export CLOUDFLARE_API_TOKEN=...   # or --token-file (0600)
bindii-bouncer-cloud cloudflare --key-file /etc/bindii/cloud.key \
  --account <account-id> --list <list-id> --limit 10000
```

- **Token permission:** the API token needs only **Account Filter Lists Edit**.
- **Prefix limits:** Cloudflare lists accept single addresses and CIDRs from /8 to /32 (IPv4) and /12 to /128 (IPv6). Wider decisions are not pushed.
- **Using the list:** reference it from a WAF custom rule, for example `(ip.src in $bindii_blocked)` with action Block.
- **What it manages:** only items whose comment is `bindii` (`--comment`) are managed. Other items in the list are never touched. An address the operator already lists under another comment is left alone, and those items count against `--limit`.
- **Operations:** additions that fit in the spare capacity are applied first, then removals, then the remaining additions. A wider prefix replacing narrower ones leaves no gap, and a full list still converges. Bulk operations are polled to completion, and HTTP 429 triggers backoff. If Cloudflare does not accept an address, the bouncer names it in its log and leaves it out for ten minutes. The others are blocked all the same, blocks that were lifted are removed, and what a refused range would have replaced stays in the list.

**AWS WAF** syncs WAFv2 IP sets, one per address family:

```sh
bindii-bouncer-cloud aws-waf --key-file /etc/bindii/cloud.key --region ap-southeast-2 \
  --scope REGIONAL --ipv4-set bindii-v4:<id> --ipv6-set bindii-v6:<id>
```

- **IAM permissions:** only `wafv2:GetIPSet` and `wafv2:UpdateIPSet` on the two sets.
- **Dedicated sets:** `UpdateIPSet` replaces the whole address list, so each IP set must be dedicated to Bindii. Addresses added by hand are removed on the next sync. The 10,000-address limit is applied per set after splitting by address family.
- **Credentials:** they come from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and the optional `AWS_SESSION_TOKEN`, as they were when the bouncer started. Restart it before temporary credentials expire, or give it a user of its own with the two permissions above. Requests are signed with Signature Version 4.
- **Updates:** each update uses the lock token from `GetIPSet`. On `WAFOptimisticLockException` it re-reads and retries.
- **Limits:** IP sets hold at most 10,000 addresses.
- **CloudFront:** use `--scope CLOUDFRONT --region us-east-1`.

## Security notes

- The Decision API can cause blocking. It is loopback by default and needs TLS plus `admin.allow_remote` elsewhere. Keys are hashed, read and write are separated, authentication failures are rate limited and locked out, and manual changes are audited.
- Bouncers validate everything they insert. Broad CIDRs need an explicit opt-in.
- A flood of automatic decisions cannot evict manual ones. The store cap evicts feed decisions first.
