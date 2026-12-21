# Architecture

Bindii is a single Go binary (`bindii`) that runs as a reverse proxy or as embedded `net/http` middleware, plus three small bouncer binaries that enforce its decisions elsewhere. This page summarises the components and how data flows between them; each component has its own page.

```mermaid
flowchart TB
  subgraph Request path
    direction LR
    IN[Listener<br/>HTTP/1.1, HTTP/2, TLS, ACME<br/>PROXY protocol] --> ID[Identity<br/>client IP, JA4, HTTP/2 and header<br/>fingerprints, correlation key, enrichment]
    ID --> DEC[Decision lookup<br/>decision store]
    DEC --> DECEP[Deception<br/>decoys, canaries]
    DECEP --> SC[Behavioural scoring<br/>windows per key]
    SC --> GATE[Rollout gate<br/>shadow, canary, enforce,<br/>allowlists]
    GATE -->|allow| UP[Upstream]
    GATE -->|challenge, tarpit, block| RESP[Uniform responses<br/>challenge page, tarpit]
  end
  SC -. events .-> SCEN[Scenario engine<br/>declarative YAML, async]
  SCEN --> STORE[(Decision store<br/>SQLite in state.data_dir)]
  DECEP --> STORE
  FEEDS[Feeds<br/>signed bundles] --> STORE
  FEEDS --> SCEN
  COLLAB[Collaboration<br/>opt-in] <--> STORE
  STORE --> API[Decision API<br/>/v1 on the admin listener]
  API --> BN[bindii-bouncer-nft<br/>nftables / ipset]
  API --> BH[bindii-bouncer-http<br/>Nginx, Caddy, Traefik]
  API --> BC[bindii-bouncer-cloud<br/>Cloudflare, AWS WAF]
  STORE --> ADMIN[Admin API, CLI, dashboard]
  GATE --> OBS[Observability<br/>metrics, traces, decision log, alerts]
  GATE --> RB[Rollback breaker]
  RB --> GATE
```

## Components

| Component | What it does | Docs |
| --- | --- | --- |
| **Proxy and pipeline** | Accepts connections, runs the inspection stages under a shared time budget with panic recovery and a circuit breaker, then forwards to the upstream (or answers with the enforced action). Fails open by default. | [proxy.md](proxy.md) |
| **Identity** | Resolves the client address (honouring `trusted_proxies`), TLS (JA4) and HTTP/2 fingerprints, a header-order fingerprint, ASN and country enrichment, and a salted correlation key that groups one client across addresses. Tracks which fingerprints are common. | [identity.md](identity.md) |
| **Behavioural scoring** | Keeps bounded per-key windows (IP, prefix, session, correlation key, ASN, JA4) and scores each request with detectors for error feedback, enumeration, payload mutation, encoding rotation, machine cadence and proxy rotation. | [scoring.md](scoring.md) |
| **Scenario engine** | Runs declarative YAML scenarios (leaky buckets, counters, triggers) over request events, asynchronously, and creates decisions. A bundled set targets agentic attack patterns. | [scenarios.md](scenarios.md) |
| **Deception** | Serves decoy routes (`/.env`, `/mcp`, `/actuator/env`) only where the upstream answers 404, issues per-client canary credentials, detects their reuse, and tarpits flagged clients. | [deception.md](deception.md) |
| **Rollout** | Shadow, canary and enforce modes; allowlists (CIDR, ASN, path, verified crawlers, Web Bot Auth); the shadow report; the automatic rollback breaker. | [rollout.md](rollout.md) |
| **Decision store and Decision API** | Persistent decisions (SQLite, WAL) with scopes, priorities and expiry; a change stream for bouncers with per-key permissions. | [decisions.md](decisions.md) |
| **Bouncers** | Enforce decisions outside Bindii: in the kernel firewall (nftables, ipset), in an existing proxy (auth subrequest), or in a cloud WAF. Separate processes with their own least privilege. | [decisions.md](decisions.md) |
| **Feeds** | Signed, versioned threat intelligence and scenario bundles, verified, staged in shadow and promoted or rolled back automatically. | [feeds.md](feeds.md) |
| **Collaboration** | Opt-in sharing of high-confidence signals and a community feed, with anti-poisoning aggregation. | [collab.md](collab.md) |
| **Admin** | The Admin API and dashboard on the admin listener (loopback, token) and the CLI over a Unix socket; an append-only audit log. | [admin.md](admin.md) |
| **Observability** | Prometheus metrics, OpenTelemetry traces, a SIEM decision log (JSON, ECS, CEF, syslog), webhooks and campaign alerts. | [observability.md](observability.md) |

## Data flow for one request

1. The listener accepts the connection. TLS and HTTP/2 fingerprints are taken once per connection.
2. **Identity** resolves who the client is: address, fingerprints, correlation key.
3. **Decision lookup** finds the strongest active decision for any of the client's keys (address, network, correlation key, session, JA4, ASN).
4. **Deception** serves a decoy or detects a replayed canary, and creates a decision if so.
5. **Scoring** updates the client's windows and scores the request; the event also goes to the **scenario engine**, which may create a decision for later requests.
6. The **rollout gate** turns the strongest intended action into what actually happens: nothing in shadow mode (recorded only), enforcement for the canary slice, enforcement in enforce mode, never for allowlisted clients.
7. Allowed requests go to the upstream. Enforced ones get the challenge page, the tarpit, or a uniform block response.
8. **Observability** records the outcome: metrics, a trace span, a decision log line if something was detected, and alerts on spikes or campaigns. The **rollback breaker** watches the would-be enforcement rate and forces shadow mode if it spikes.

Decisions created anywhere reach the **bouncers** through the Decision API's change stream within seconds, and survive restarts in the decision store.

## Process and privilege layout

| Process | Runs as | Privileges | Talks to |
| --- | --- | --- | --- |
| `bindii serve` | `bindii` (packages) or UID 65532 (images) | None, or `CAP_NET_BIND_SERVICE` for ports below 1024 | Clients, the upstream, feeds, the collaboration service, telemetry endpoints |
| `bindii-bouncer-nft` | Dynamic user (systemd) or UID 0 in a container | `CAP_NET_ADMIN` only | The Decision API (read-only key), the kernel firewall |
| `bindii-bouncer-http` | Unprivileged | None | The Decision API, your proxy's auth subrequests |
| `bindii-bouncer-cloud` | Unprivileged | None | The Decision API, the cloud WAF API |
| `bindii` CLI | An operator in `admin.socket_group` | Socket access | The admin socket (or the admin listener with the token) |

The process that parses untrusted HTTP never holds firewall privileges, and the process that holds them only ever reads decisions.
