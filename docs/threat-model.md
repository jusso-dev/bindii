# Threat model

This is the STRIDE threat model for a Bindii deployment: what Bindii protects, who attacks it, the threats at each trust boundary, how Bindii mitigates them, and what it does not try to do. It reflects the code at the time of writing; each mitigation names the setting or document that implements it, so the model can be checked against the code.

## Assets

| Asset | Why it matters |
| --- | --- |
| The protected upstream | Bindii sits in front of it. Availability and integrity of its traffic are the point of the deployment. |
| The decision store (`state.data_dir`) | Decisions block, tarpit or challenge clients. Tampering can lock out legitimate users or release attackers. |
| Feeds (indicators and scenarios) | A poisoned or downgraded feed becomes decisions and detection logic on every subscriber. |
| Keys and tokens | The admin token, bouncer API keys, feed signing keys, the collaboration node key, canary and session salts. Each grants a capability; some (the admin token) grant everything. |
| Logs (decision log, audit log, process log) | Evidence for incident response and the SIEM. Contain client addresses and fingerprints (personal data). |
| The admin interface | The Admin API, the Decision API, the dashboard and the CLI socket. They can change every decision and setting. |
| Collaboration signals | Shared with the community service; personal data, and an input to other operators' decisions. |

## Attackers

- **AI-driven offensive agents.** Automated, adaptive, patient. They probe, mutate payloads, rotate addresses and fingerprints, read error feedback, retry after being slowed, and may try to fingerprint Bindii itself. This is the attacker Bindii is built to detect.
- **Feed poisoners.** Want Bindii to block legitimate users (or a competitor's customers) by planting indicators, or to blind it by rolling a feed back. May control a mirror, a network path, or a stolen signing key.
- **Collaboration poisoners.** Run many sybil nodes to push false signals into the community feed, or to whitewash their own addresses.
- **Malicious insiders with network access.** Can reach internal addresses, maybe the admin listener's network, but hold no admin credentials.
- **A compromised upstream.** The application behind Bindii returns hostile responses: oversized bodies, header injection, paths that collide with decoys.
- **Supply-chain attackers.** Tamper with Bindii's source, dependencies, build or release artefacts, or a base image.

## Trust boundaries

```mermaid
flowchart LR
  subgraph Internet["Untrusted: the Internet"]
    C[Clients and agents]
  end
  subgraph Edge["Semi-trusted: your edge"]
    LB[Load balancer / TLS terminator<br/>server.trusted_proxies]
  end
  subgraph Host["Bindii host or pod"]
    B[bindii serve<br/>non-root, no capabilities]
    S[(state.data_dir<br/>decisions, keys, tokens)]
    A[Admin listener 127.0.0.1:9876<br/>Admin API, Decision API, /metrics<br/>or :9876 with TLS when exposed to cluster bouncers]
    U[Admin socket /run/bindii/admin.sock<br/>mode 0660]
    N[bindii-bouncer-nft<br/>CAP_NET_ADMIN only]
  end
  subgraph App["Trusted: your application"]
    UP[Upstream]
  end
  subgraph Remote["External services"]
    F[Feed publishers<br/>signed bundles over HTTPS]
    CO[Collaboration service]
    SIEM[SIEM / OTLP / webhooks]
  end
  OP[Operators] -->|CLI via socket group| U
  OP -->|token or SSH tunnel| A
  C -->|HTTP| LB -->|HTTP + X-Forwarded-For| B
  C -.->|direct, if exposed| B
  B -->|HTTP| UP
  B <--> S
  B --- A
  B --- U
  N -->|bouncer key, read only| A
  N -->|nft| K[(Kernel firewall)]
  F -->|signature-verified| B
  B <-->|signed, opt-in| CO
  B -->|decision log, metrics, alerts| SIEM
```

Each arrow that crosses a box is a trust boundary: client to Bindii, edge to Bindii (forwarded headers), Bindii to upstream, operators to the admin interfaces, the bouncer to the Decision API and the kernel, feeds and collaboration into Bindii, and telemetry out of it.

## Threats and mitigations

STRIDE: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege.

| # | Threat | STRIDE | Mitigations | Residual risk |
| --- | --- | --- | --- | --- |
| 1 | **Request smuggling** between Bindii and the upstream or a front proxy (conflicting `Content-Length` and `Transfer-Encoding`, obsolete line folding). | T, E | Go's HTTP/1 parser rejects conflicting framing and obsolete folding; Bindii re-frames every request it forwards rather than streaming raw bytes; hop-by-hop headers (and any named in `Connection`) are stripped ([proxy.md](proxy.md)). | A front proxy with its own parsing bugs can still desynchronise with Bindii. Use HTTP/2 or a well-maintained proxy at the edge. |
| 2 | **Header spoofing**: a client sends `X-Forwarded-For` or `Forwarded` to impersonate another address, escape a decision or land on an allowlist. | S | Inbound forwarding headers are removed unless the TCP peer is in `server.trusted_proxies` ([proxy.md](proxy.md)); PROXY protocol is accepted only from trusted proxies; allowlisted user agents require a CIDR as well ([rollout.md](rollout.md)); verified crawlers need forward-confirmed reverse DNS or Web Bot Auth signatures made for one of this site's own host names. | A misconfigured `trusted_proxies` (for example a whole cloud range) re-opens spoofing. Keep it to your own load balancers. |
| 3 | **State exhaustion**: an attacker creates unbounded keys (addresses, sessions, paths) to grow memory or evict useful state. | D | Every store is bounded: the scoring store by `state.max_memory_mb` with LRU eviction ([benchmarks.md](benchmarks.md) measures it), sessions per IP capped, scenario keys capped, the decision store capped with feed decisions evicted first and manual decisions never evicted ([decisions.md](decisions.md)); the inspection budget fails open rather than slowing requests. | Eviction under a flood can drop the state that would have caught a slow attacker. That is the chosen trade-off: Bindii stays up and fast. |
| 4 | **Tarpit exhaustion**: an attacker opens many tarpitted connections to tie up file descriptors and memory, or turns the tarpit against Bindii itself. | D | `tarpit.max_connections`, per-IP limits and a total buffer cap; at the limit the tarpit answers immediately with the generic response; per-write deadlines and a hard `max_duration` stop clients that stop reading ([deception.md](deception.md)); `LimitNOFILE` in the unit. | Tarpitting costs Bindii a goroutine and a socket per held connection, by design. |
| 5 | **Feed tampering and downgrade**: a modified bundle, a replayed old version, a rollback to a poisoned version, or a malicious mirror. | T, S | Ed25519 signatures over the index and every file; trusted keys pinned in configuration and revocable; monotonic versions with downgrade refusal; HTTPS only; staged (shadow) activation with automatic rollback on a spike; size and extraction limits ([feeds.md](feeds.md)). | A stolen publisher signing key can sign a poisoned bundle; staging and the spike breaker limit the blast radius. Publishers must protect their keys. |
| 6 | **Collaboration poisoning**: sybil nodes push false signals, or one node floods. | T, S | Opt-in; signals from registered node keys; an address is published only at a quorum of independent reporters on different networks, with all new nodes sharing one seat; co-reporting new nodes are linked and quarantined; rate limits; revoked or contradicted reporters withdraw their entries; the community feed contributes addresses only and defaults to a non-blocking action ([collab.md](collab.md)). | An attacker controlling many networks can still reach quorum. Use community decisions as log or challenge, not block, until trusted. |
| 7 | **Admin exposure**: an attacker reaches the Admin or Decision API, or steals the admin token. | S, E, I | Admin listener on loopback by default; non-loopback needs `admin.allow_remote` and TLS; token required over TCP (created 0600); the CLI refuses to send the token over plain HTTP off-host; the socket is 0660 to `admin.socket_group`; bouncer keys are hashed, read and write separated, and cannot reach the Admin API; authentication failures are rate limited and locked out ([admin.md](admin.md)). In Kubernetes the admin listener stays on loopback inside the pod unless the chart's `adminService` is enabled for cluster bouncers. Then it listens on the pod network with admin TLS, and with `networkPolicy.enabled` the chart refuses to render unless `adminService.allowedFrom` limits who may connect (for host-network bouncers, the node CIDRs). | Anyone in `admin.socket_group`, or with root on the host, has full control. Treat them as administrators. With `adminService` and no NetworkPolicy, every pod in the cluster can reach the admin port (TLS and the token or a bouncer key are still required). |
| 8 | **Repudiation of administrative changes**. | R | Append-only audit log, synced before the call returns, with an `attempt` line before any change; auditing fails closed ([admin.md](admin.md)). | A host administrator can edit the file. Ship the audit log to a SIEM for tamper evidence. |
| 9 | **Log injection**: attacker-controlled paths, headers or user agents forge log lines, break SIEM parsing or inject terminal escapes. | T, R | Decision log fields are sanitised: control characters (newlines, terminal escapes) become `\uXXXX`, invalid UTF-8 is replaced; CEF and syslog escape their own delimiters; Prometheus labels are escaped ([observability.md](observability.md)). | Downstream tools that re-render logs as HTML must still escape them. |
| 10 | **Detection evasion and fingerprinting Bindii**: an agent learns which behaviours trip detection, detects the decoys and tarpit, or sends requests that are slow to inspect so that Bindii fails open. | I, E | The text scored per request is bounded whatever its size, and overrunning the inspection budget never undoes the action of a completed stage, so stored blocks hold ([proxy.md](proxy.md)); enforced responses never disclose the reason, and with `generic_errors: true` every inspection response is identical; optional response jitter (`jitter_ms`) blurs timing; decoys only where the upstream answers 404 (so they look real); per-client canaries; shadow mode during rollout ([deception.md](deception.md)). | No stage runs while the circuit breaker is open, or for a request whose client identity could not be resolved, so stored decisions are not applied then either: a bug that lets a client make inspection fail would release its blocks. A patient, well-resourced agent can learn the thresholds by trial. An attack from many addresses, compared with the number of visitors, can trip the automatic rollback and have enforcement switched off until an operator resumes it ([rollout.md](rollout.md)); a few addresses cannot, however much they send. Slow, low-rate behaviour and well-behaved machine cadence evade detection today ([benchmarks.md](benchmarks.md), Known gaps). |
| 11 | **Compromised upstream**: oversized or hostile responses, decoy collisions, header injection into clients. | D, T | A response header timeout on the upstream transport (`proxy.response_header_timeout`, capped by `upstream.timeout`); the decoy conflict check disables any decoy the upstream serves; Bindii does not parse response bodies for detection. | Bindii is a reverse proxy, not a sandbox for the upstream: a compromised application can still harm its own users. |
| 12 | **Supply-chain compromise** of source, dependencies, build or images. | T, E | Pinned dependencies (`go.sum`) and `govulncheck` in CI and before release; GitHub Actions pinned by commit; base images pinned by digest; reproducible builds (`-trimpath`, fixed flags, commit timestamps); release artefacts and images signed keylessly with Sigstore and attested with SLSA build provenance; SBOMs (SPDX and CycloneDX) for every archive, package and image (image SBOMs also as signed attestations); images scanned with Trivy before and after publishing ([verify.md](verify.md)). | A compromise of the GitHub repository or its workflow can produce validly signed artefacts. Verify the signing identity (the release workflow on a tag), not just that a signature exists. |
| 13 | **Privilege escalation through the firewall bouncer**: the process holding `CAP_NET_ADMIN` is compromised. | E | The nftables bouncer is a separate process and image from the daemon, so the daemon that parses untrusted HTTP never holds firewall privileges; the bouncer holds only `CAP_NET_ADMIN`, has no shell in its image, a read-only root filesystem, no new privileges, a read-only Decision API key, and touches only its own `inet bindii` table; broad CIDRs need an explicit opt-in ([decisions.md](decisions.md)). | Its input is the Decision API, so a compromised daemon can still make the bouncer block addresses (but not run code with its privileges). |
| 14 | **Secrets in images or configuration**. | I | No secrets are baked into images; the admin token is generated at first start in `state.data_dir`; packages ship configuration without secrets (`/etc/bindii` is `root:bindii` 0750, the file 0640); Helm mounts secrets from a Secret read-only with mode 0400 (0440 with the pod's fsGroup), and Bindii refuses a token file readable by others; bouncer keys are read from files or systemd credentials. | Operators who put tokens in Helm values or environment variables expose them to anyone who can read those. |
| 15 | **Framing visitors**: an attacker uses, or claims, the browser that a site's visitors have, and misbehaves so that they are held for it. | D, S | Decisions made for what a fingerprint did apply in full to that fingerprint at the addresses it came from, not to others there. Other addresses with it are asked to pass a challenge at most, and are left alone if some are known to visit ([scenarios.md](scenarios.md#decisions-on-a-fingerprint)); behaviour scores do the same ([scoring.md](scoring.md)); fingerprints seen from more than 50 addresses are never decided on. | On a quiet site, visitors with the attacker's browser see the one-second challenge for as long as the decision lasts. An API client with that fingerprint cannot pass it: allowlist it. |
| 16 | **Luring visitors**: somebody has the browsers of others ask this site for a decoy or for other things that are held, with a picture on a page of their own (`<img src="https://example.com/.env">`) or in a post, an issue or a mail on this site, so that whoever sees it cannot use the site any longer. | D | Browsers mark such requests (`Sec-Fetch-Site: cross-site`; a WebSocket has the `Origin` of the page, and what is loaded in advance has `Sec-Purpose: prefetch`), and pages cannot change that. They count as another client of the same address, and decisions about them hold only them ([decisions.md](decisions.md)). So does a decision that a single picture on a page of this site is enough for (`Sec-Fetch-Dest: image`). Bouncers and the community do not hear of either. Whoever claims it for all requests is held for all requests, and what was decided on an address or a fingerprint applies with the claim as well. | Browsers send the mark over HTTPS only (and to loopback), and those older than about 2023 do not send it at all. A visitor who is led to click on a link to a decoy is held. Safari does not say whether somebody clicked, so that a visitor who was lured cannot come by links from other sites meanwhile, only by the address. Whoever claims the mark now and then has twice as many tries: as one client and as the other. Where that matters more than the decoys, set `deception.hit_action: log`, or shorten `deception.hit_decision_duration`. |
| 17 | **Connections held open**: a client opens as many connections or HTTP/2 streams as it can, sends a request bit by bit, or never reads the response. | D | Headers have to be there within 5 seconds, bodies have to get on, and a response that nobody reads ends after a minute if the client has more than a few of them ([proxy.md](proxy.md#timeouts)). Before memory or file descriptors run out, the connections of whoever has most are closed ([proxy.md](proxy.md#connections)). | Many addresses at once can still use up the connections with requests that take long. That is for the network defences in front, or the load balancer. |

## Residual risks

- **Detection is probabilistic.** Bindii raises the cost of automated attacks; it does not guarantee to catch them. The measured recall and its gaps are in [benchmarks.md](benchmarks.md).
- **False positives block real users.** Shadow mode, canary rollout, allowlists, the automatic rollback breaker and uniform generic responses limit the harm, but a badly tuned deployment in enforce mode can still turn away customers. Follow the rollout path in [operator-guide.md](operator-guide.md).
- **Shared NAT and carrier-grade NAT** concentrate many users on one address. Bindii caps IP-only evidence below block for that reason, but challenges can still reach innocent users behind a busy address.
- **The host is trusted.** Root on the Bindii host, or `admin.socket_group` membership, is full control of Bindii.

## Non-goals

- Volumetric DDoS mitigation at the network layer. Bindii works at L7 behind your network defences; the nftables bouncer blocks decided addresses but is not a scrubbing service.
- A general-purpose signature WAF. Bindii looks at behaviour, not payload signatures for known exploits; pair it with your existing WAF rules if you need those.
- TLS termination policy, certificate management at scale, or bot management for logged-in users' business logic.
- Protecting the upstream from its own bugs once a request is allowed.
