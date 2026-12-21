# Bindii

Bindii is a lightweight, open-source behavioural firewall written in Go. It detects and blocks AI-driven and agentic attacks at Layer 7 and Layer 3/4.

Bindii is named after the bindii, the small Australian burr whose sharp spines catch anything that walks over it.

## Why

Signature WAFs inspect one request at a time. Autonomous offensive agents don't need a single perfect payload: they probe, mutate encodings, read error responses and retry at machine speed, often rotating through proxies. Bindii tracks behaviour across requests and identities instead.

## Architecture

```
client ──> [ L7 proxy or net/http middleware ]
              │  identity ─ decision lookup ─ deception ─ scoring ─ scenarios ─ rollout gate
              ▼
          upstream app

decisions ──> Local Decision API ──> bouncers (nftables, Nginx, Caddy, Traefik, Cloudflare, AWS WAF)
feeds (Ed25519 signed) ──> scenarios and indicators
```

- One request pipeline is shared by the standalone reverse proxy and the embeddable middleware, so detection logic is written once.
- Inspection is time-budgeted and fails open by default, so Bindii never becomes the reason the protected app goes down.
- Everything starts in shadow mode: decisions are logged, not enforced, until the operator promotes them.

## Planned features

- Standalone L7 reverse proxy and embeddable `net/http` middleware
- Client identity from JA4 TLS and HTTP/2 fingerprints, ASN and correlation keys that follow clients across rotating IPs
- Stateful behavioural scoring and declarative YAML scenarios for agentic attack patterns
- Decoy routes, canary values and slow-drip tarpits
- Shadow, canary and enforce rollout modes with allowlists and automatic rollback
- Local Decision API with L3/L4 (nftables) and L7 bouncers
- Ed25519-signed, self-updating threat intelligence and scenario feeds
- Opt-in collaborative signals with anti-poisoning controls

## Quick start

The quickest way to see Bindii work is the Docker Compose quickstart, which runs it in shadow mode in front of a sample site ([walkthrough](deploy/compose/README.md)). This builds the image from the checkout; drop the second `-f` to pull the published image instead:

```sh
cd deploy/compose
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
curl http://127.0.0.1:8080/
```

For production use the signed `.deb` and `.rpm` packages (hardened systemd unit), the container images (`ghcr.io/jusso-dev/bindii`), or the Helm chart: see the [operator guide](docs/operator-guide.md), and [verify.md](docs/verify.md) to check signatures. From source:

```sh
go install github.com/jusso-dev/bindii/cmd/bindii@latest
bindii config validate docs/examples/bindii.yaml
bindii serve --config docs/examples/bindii.yaml
```

Configuration is strict YAML. Unknown keys are errors. Any key can be overridden with an environment variable using the `BINDII_` prefix and `__` for nesting, for example `BINDII_SERVER__LISTEN=:8443`. Precedence is defaults, then file, then environment, then flags. See [docs/configuration.md](docs/configuration.md).

## Status

The initial build roadmap, tracked in the issues below, is complete. Documentation: [architecture](docs/architecture.md), [operator guide](docs/operator-guide.md), [threat model](docs/threat-model.md), [benchmarks](docs/benchmarks.md).


1. [#1 Project bootstrap, Go layout, config schema and CI pipeline](https://github.com/jusso-dev/bindii/issues/1)
2. [#2 Core L7 reverse proxy and embeddable net/http middleware](https://github.com/jusso-dev/bindii/issues/2)
3. [#3 Client identity, TLS/JA4 and HTTP/2 fingerprinting layer](https://github.com/jusso-dev/bindii/issues/3)
4. [#4 Stateful L7 behavioural scoring engine](https://github.com/jusso-dev/bindii/issues/4)
5. [#5 Declarative YAML behavioural scenario engine and starter AOF ruleset](https://github.com/jusso-dev/bindii/issues/5)
6. [#6 Deception, canary routes and adaptive tarpit engine](https://github.com/jusso-dev/bindii/issues/6)
7. [#7 Safe rollout, allowlisting and anti-false-positive guardrails](https://github.com/jusso-dev/bindii/issues/7)
8. [#8 Local Decision API and L3/L4 plus L7 bouncer architecture](https://github.com/jusso-dev/bindii/issues/8)
9. [#9 Signed, self-updating threat intelligence and scenario feeds](https://github.com/jusso-dev/bindii/issues/9)
10. [#10 Opt-in collaborative signal sharing and anti-poisoning pipeline](https://github.com/jusso-dev/bindii/issues/10)
11. [#11 CLI, local Admin API and lightweight status UI](https://github.com/jusso-dev/bindii/issues/11)
12. [#12 Observability, SIEM export and alerting](https://github.com/jusso-dev/bindii/issues/12)
13. [#13 Adversarial AI-agent test harness and latency benchmark suite](https://github.com/jusso-dev/bindii/issues/13)
14. [#14 Packaging, deployment, SBOM and security hardening](https://github.com/jusso-dev/bindii/issues/14)

## Repository layout

| Path | Purpose |
| --- | --- |
| `cmd/bindii` | Daemon and CLI entrypoint |
| `internal/` | Private packages: config, logging, lifecycle, proxy, identity, scoring and so on |
| `pkg/middleware` | Public embeddable `net/http` middleware |
| `pkg/client` | Public Decision API client for third-party bouncers |
| `scenarios/`, `decoys/` | Bundled scenarios and decoy templates |
| `deploy/` | Container, Compose, Helm and systemd assets |
| `test/` | Integration tests and the adversarial harness |
| `docs/` | Documentation |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Licensing decisions for third-party methods, including JA4, are recorded in [docs/licensing.md](docs/licensing.md).
