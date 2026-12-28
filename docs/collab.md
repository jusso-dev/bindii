# Collaborative signal sharing

Bindii nodes can optionally share what they see with a community service. The service combines independent reports into a community feed that every participating node can subscribe to. Collaboration is **off by default**. Nothing is shared and nothing is fetched until you opt in.

Shared signals can be abused. An attacker can send fake reports to get innocent addresses blocked (a false-flag denial of service), or to hide their own infrastructure. So the format is deliberately small, every batch is signed, and the reference aggregation only publishes an address when enough independent and trusted reporters agree on it.

## Opting in

```yaml
collab:
  enabled: false                 # opt-in only
  endpoint: "https://collab.example.org/v1"
  share_signals: true            # upload signals (needs enabled)
  receive_community_feed: true   # subscribe to the community feed (needs enabled)
  privacy:
    hash_session_keys: true      # cannot be turned off
    truncate_paths: true         # send normalised paths; false sends no path at all
    drop_query_strings: true     # cannot be turned off
    min_report_delay: 5m         # hold signals back to reduce timing correlation
  node_key_file: ""              # default <state.data_dir>/collab/node.key
  batch_interval: 5m
  max_queue: 10000               # oldest signals are dropped when full
  min_score: 80                  # behaviour score at or above which a request is shared
  community_feed:
    url: "https://collab.example.org/v1/feed/index.json"
    trusted_keys: ["ed25519:BASE64PUBLICKEY"]
    action: challenge            # log | challenge | tarpit | block
```

`collab.community_feed`, `receive_community_feed` and `min_score` apply on a hot reload. So does switching `collab.enabled` or `share_signals` off: nothing is queued or sent from then on. Switching them on takes a restart, unless they were on when Bindii started. The other settings need a restart.

The endpoint and feed URL must use HTTPS. TLS certificates are always verified.

## Exactly what is shared

Each signal carries only these fields. The wire format is checked by a golden-file test, and a test fails if any other field is added to it.

| Field | Content |
| --- | --- |
| `ip` | The client address. Private, loopback, link-local, multicast, shared (carrier-grade NAT, `100.64.0.0/10`), benchmarking, reserved and other special-purpose addresses are never shared, nor are IPv6 addresses that embed an IPv4 one (NAT64, 6to4, Teredo) |
| `asn` | The client's autonomous system number |
| `ja4` | The TLS ClientHello fingerprint (validated JA4 format) |
| `h2` | The HTTP/2 fingerprint hash |
| `correlation` | The correlation key, **re-salted** with an HMAC of a node secret and the day. Reports from different days or different nodes cannot be linked through it, and the local key cannot be recovered from it. It is omitted for keys shared by many clients |
| `path` | The normalised path (numeric, UUID, hex and token-like segments replaced with placeholders, and any segment containing `@`, `%`, `=`, `;` or `,`, or longer than 40 characters, replaced with `{x}`), without a query string or fragment, at most 256 bytes. It is omitted when `truncate_paths` is false. Normalisation cannot recognise every identifier (a plain user name in a path is kept), so set `truncate_paths: false` if your paths carry personal data |
| `scenario` | The name of the scenario that matched. Your own scenario names are shared as written, so do not put organisation or customer names in them |
| `decoy` | The decoy route that was requested |
| `evidence` | `canary_reuse`, `decoy_hit`, `scenario_match` or `score_threshold` |
| `score` | The behaviour score |
| `observed_at` | First observation, rounded down to the minute |
| `count` | How many times the same signal was seen in the batch |

Each batch also carries the node id, a batch id, the send time, the Bindii version and an Ed25519 signature.

**Never shared:** request bodies, query strings, fragments, cookies, authorisation and other headers, user agents, raw session tokens or session keys, local correlation keys, user identifiers, full URLs, hostnames, response content, canary secret values, and allowlisted clients (allowlisted addresses, ASNs and user agents, verified crawlers and Web Bot Auth signers). The ASN of decoy, canary and scenario evidence comes from the local enrichment database, so a client in an allowlisted ASN is not reported even before it makes an ordinary request.

Run `bindii collab preview` to see the exact JSON the next upload would carry (before signing; if a batch is awaiting acknowledgement, that batch). `--all` shows every queued signal, including those still inside `min_report_delay`.

## When a signal is reported

| Evidence | Reported when |
| --- | --- |
| `canary_reuse` | A client presents a canary secret issued by a decoy |
| `decoy_hit` | A client requests a decoy route |
| `scenario_match` | A scenario with an action other than `log` matches an IP address (staged feed scenarios are not reported) |
| `score_threshold` | A request's behaviour score reaches `min_score` |

Signals are reported in every rollout mode, including shadow, because they describe what the client did rather than what Bindii enforced.

## How signals leave the node

Signals are queued locally (bounded by `max_queue`, persisted with mode 0600 in `<state.data_dir>/collab/queue.json`). Repeats of the same signal are counted rather than queued again. When the queue is full, the oldest signal with the weakest evidence is dropped, or the new signal if everything queued is stronger, so a flood of behavioural signals cannot push out decoy and canary evidence.

Every `batch_interval`, signals older than `min_report_delay` are gzip-compressed, signed and uploaded to `<endpoint>/signals`, in batches sized to stay inside the service's hourly budget (5000 signals per node). A signed batch is resent with the same bytes and batch id until the service acknowledges it (a 2xx, or 409 when it already has it), so a lost acknowledgement never counts signals twice; the pending batch survives restarts. If it is still unacknowledged after 45 minutes it is re-signed with a new id (the service refuses batches older than an hour); if the original had in fact arrived, those signals are counted twice, which only adds to the count of reports that one node already made. Repeats reported during an upload stay queued for the next batch. When the endpoint fails, uploads back off from one minute up to six hours, and the queue is kept. Redirects and unexpected responses count as failures.

Collaboration never affects local detection or enforcement. Reporting never blocks a request, and a missing endpoint, a full queue or an unreadable node key is only logged.

`bindii collab status` shows whether sharing is on, the node id, the endpoint, whether the node is registered, the queue size, dropped and uploaded counts, any batch awaiting acknowledgement, and the last upload and error. Neither command creates a key, writes the queue, contacts the service or prints the private key.

### Node identity

On the first start with sharing on, Bindii creates an Ed25519 key in `node_key_file` with mode 0600. The node id is `n_` followed by 20 hex characters of the SHA-256 of the public key. Before its first upload the node registers by posting a registration to `<endpoint>/nodes`: its node id, base64 public key, Bindii version and creation time, signed with the key itself (proof of possession; the service refuses registrations older than ten minutes). The service may add its own registration friction, such as an invitation. If the key is stolen, ask the service to revoke the node id, delete the key file and restart. A new key is then created, and it starts again with low reputation.

## Receiving the community feed

The community feed is a signed feed in the format described in [feeds.md](feeds.md), installed as the source `community` (a reserved source name). It is subject to the same verification, staging, expiry and rollback as any other feed. Only IP and CIDR indicators are taken from it. Its decisions have `origin: collab` and use `community_feed.action`, which defaults to `challenge` rather than `block` until you trust the feed. Allowlists, shadow mode and canary rollout all apply to them.

## Reference aggregation and anti-poisoning

The aggregation logic lives in `internal/collab/aggregate`, so it can be tested and reused by a community server. Its rules:

1. **Registered, signed, fresh, unique batches.** Nodes register with a self-signed registration. Batches must verify against a registered, unrevoked node key. Duplicate batch ids (replays), batches older than an hour and batches more than five minutes in the future are rejected.
2. **Server-side facts only.** The network of a reporting node is the one the service saw it register from. The network of a reported address comes from the service's own lookup (falling back to the /16 or /32). The ASN a node puts in a signal is informational and is never used for trust decisions.
3. **Evidence weighting.** A report counts as the reporter's reputation multiplied by an evidence weight: `canary_reuse` 1.0, `decoy_hit` 0.9, `scenario_match` 0.6, `score_threshold` 0.4.
4. **Reporter reputation** in [0, 1]. New nodes start at 0.2. Reputation grows with confirmed reports (up to 0.6 over 50 confirmations) and with age (up to 0.2 over 90 days, but only in proportion to the node's track record, so a key cannot gain standing by waiting), and is capped at 0.95. A node is **established** after 10 confirmations and 14 days.
   - A confirmation is earned only when an address the node reported is **first** published, and only for reports received before publication. Reporting an address already in the public feed earns nothing, and re-publishing earns nothing.
   - When an address would not have been published without a honeypot's report, only reports received before the honeypot's own report earn a confirmation, and at most one such confirmation a day. An attacker can drive a honeypot with addresses it controls, in either order, so this path is deliberately slow: becoming established through it alone takes at least ten days.
   - A node earns at most one confirmation per target network and at most five a day.
   - Each contradicted report (an upheld dispute, or a report against benign infrastructure) costs 0.1, once per node and address, and each upheld dispute also halves what is left, so repeated false reports remove a reporter's standing in a few steps. Penalties do not decay in the reference implementation; a service may choose to age them out.
5. **Quorum.** An address is published only when at least 3 independent reporters, with a combined weight of at least 1.5, report it within 24 hours. Independent means different networks: nodes in the same ASN count once, at the strongest weight among them, and as established if one of them is, and nodes whose network is unknown share one bucket. **All nodes that are not yet established share a single seat**, however many networks they are in, so any number of new keys counts as one reporter. Each node counts once per address.
6. **Honeypot verification.** Project-operated honeypot nodes have reputation 1.0, and a decoy or canary hit on a honeypot counts at full weight (it is verified by construction); a honeypot's behavioural scores are weighted like anyone else's. A honeypot plus one more independent reporter (for example the shared seat of new nodes), with a combined weight of at least 1.125, is enough.
7. **Benign infrastructure protection.** Addresses in the benign list (verified search engine crawlers, major CDNs and public resolvers, monitoring services and cloud health checks) are never published, and reporting them counts as a contradiction. The list is kept in the feed repository and changed through review.
8. **Rate limits and anomaly detection.** A node may submit 5000 signals per hour. A batch that would exceed the limit is rejected whole (HTTP 429) without consuming its batch id. A node whose recently reported addresses (at least 50 distinct addresses in six hours) are 80% or more in one network it has not consistently reported before is quarantined pending review. One persistent attacker reported every minute is not a campaign, and neither is a network the node has always seen. A quarantined node's reports are held, not discarded: `Release` restores them after review.
9. **Sybil resistance.** New nodes cannot reach quorum alone (they share one seat). Addresses that an established node or a honeypot also reported, or that were published, are what honest nodes have in common (busy scanners) and are ignored. New nodes registered within an hour of each other that co-report at least 3 other addresses are linked, and connected groups of 3 or more are quarantined (their reports held). Padding with unique addresses does not hide the shared targets, and a node released after review is not linked again.
10. **Withdrawal and expiry.** When a node is revoked (for example a stolen key), quarantined or contradicted, every entry that no longer reaches quorum without it is withdrawn at once. Entries otherwise expire 48 hours after the last report unless reconfirmed.
11. **Transparency and disputes.** Each published entry carries its reporter count, weight, strongest evidence, scenarios and first and last report times. Every addition and removal is recorded with a reason in a changelog (`Changelog`). A disputed address is removed immediately and suppressed, and its reports are held. The reporters lose reputation only if the dispute is upheld; a rejected dispute lifts the suppression with no penalty and restores the reports.
12. **Expiry rests on server time.** An entry expires 48 hours after the last report the service received, not the time a node claims.
13. **Capacity.** The reference aggregator bounds the reports it holds (2,000,000) and the nodes it registers (100,000), and answers 503 when full.

Reports and entries name single addresses. An attacker with IPv6 who takes another address of the same /64 for each request or each site is therefore seldom reported by three nodes, although each node holds the whole /64 locally. The service does not publish whole networks, because some providers put many customers into one /64.

**Bootstrapping.** Until nodes are established, all new nodes share one seat, so at launch only the honeypot rule can publish. Register project honeypots, in different networks, and have them reporting before the first `Publish`: they are how honest nodes earn their first confirmations, and they corroborate the busy scanners that honest new nodes have in common (otherwise new nodes registered together that report the same scanners may be held as a Sybil cluster until reviewed and released). A node with no remaining reputation is not counted as a reporter.

The signature covers the signals in canonical form: plain (not IPv4-mapped) addresses and `observed_at` rounded down to the minute. Other clients must sign that form; anything else is rejected.

`aggregate.Handler` is a reference HTTP front end: `POST /nodes` (201, or 409 when already registered) and `POST /signals` (202, or 409 for a batch already received; 401 unknown node, 403 quarantined, 422 stale, 429 over the rate limit, 503 at capacity). `HandlerOptions.AdmitRegistration` adds registration friction (an invitation, proof of work, a per-network limit), and with an `Operator` check `POST /nodes/{id}/revoke` revokes a stolen key. When a node gets 401 it registers again before its next upload, so a service that lost its registrations recovers by itself. A revoked key is refused at registration (403): the node stops uploading and `bindii collab status` says the key was revoked (delete the key file and restart to create a new one).

`aggregate.Bundle` turns the published entries and changelog into a signed community feed bundle (`indicators/ipv4.txt`, `indicators/ipv6.txt` and `CHANGELOG.md`) in the [feeds.md](feeds.md) format, which nodes subscribe to as `collab.community_feed`.

## Privacy and data protection

IP addresses are personal data in many jurisdictions, including under the GDPR and the Australian Privacy Act. Before you opt in:

- Decide your lawful basis for sharing. For security monitoring this is usually legitimate interests in protecting the service. Record that assessment.
- Mention the sharing in your privacy notice, including that attacker addresses and fingerprints are shared with the community service operator for security purposes.
- Check where the community service stores data, and whether that is a cross-border transfer that needs safeguards.
- Shared signals describe behaviour against decoys and detection rules, not ordinary use of your service. Raise `min_score`, or rely only on decoy and canary evidence, if you want to share less.
- Use `bindii collab preview` to audit what is shared, and set `share_signals: false` to stop. You can still receive the community feed without sharing.
