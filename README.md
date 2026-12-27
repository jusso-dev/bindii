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

## Features

- Standalone L7 reverse proxy and embeddable `net/http` middleware
- Client identity from JA4 TLS and HTTP/2 fingerprints, ASN and correlation keys that follow clients across rotating IPs
- Stateful behavioural scoring and declarative YAML scenarios for agentic attack patterns
- Decoy routes, canary values and slow-drip tarpits
- Shadow, canary and enforce rollout modes with allowlists and automatic rollback
- Local Decision API with bouncers for nftables and ipset, Nginx, Caddy, Traefik, Cloudflare and AWS WAF
- Ed25519-signed, self-updating threat intelligence and scenario feeds
- Opt-in collaborative signals with anti-poisoning controls

## Quick start

The quickest way to see Bindii work is the Docker Compose quickstart, which runs it in shadow mode in front of a sample site ([walkthrough](deploy/compose/README.md)). From a checkout of this repository:

```sh
cd deploy/compose
docker compose up -d
curl http://127.0.0.1:8080/
```

To build and run the daemon from source (Go 1.27 or later):

```sh
go build -o bindii ./cmd/bindii
./bindii config validate docs/examples/bindii.yaml
./bindii serve --config docs/examples/bindii.yaml
```

Bindii then listens on port 8080 and passes requests on to an application at `http://127.0.0.1:3000`. Without one, it answers `Bad Gateway`: start yours, or name its address with `BINDII_UPSTREAM__URL=http://127.0.0.1:5000`. `./bindii status --config docs/examples/bindii.yaml` shows what it has seen, and `./bindii dashboard` with the same option prints the address of the dashboard. State goes to `./data`, with the token to sign in there in `./data/admin.token`.

[Releases](https://github.com/jusso-dev/bindii/releases) carry signed archives, `.deb` and `.rpm` packages (with a hardened systemd unit) and container images (`ghcr.io/jusso-dev/bindii`), which the Helm chart uses too. See the [operator guide](docs/operator-guide.md) for each kind of installation, and [verify.md](docs/verify.md) to check signatures.

Configuration is strict YAML. Unknown keys are errors. Any key can be overridden with an environment variable using the `BINDII_` prefix and `__` for nesting, for example `BINDII_SERVER__LISTEN=:8443`. Precedence is defaults, then file, then environment, then flags. See [docs/configuration.md](docs/configuration.md).

## Status

The initial roadmap ([issues #1 to #14](https://github.com/jusso-dev/bindii/issues?q=is%3Aissue+is%3Aclosed)) is complete. The first release is [v0.1.0](https://github.com/jusso-dev/bindii/releases/tag/v0.1.0).

Documentation: [architecture](docs/architecture.md), [operator guide](docs/operator-guide.md), [configuration](docs/configuration.md), [upgrading](docs/upgrading.md), [threat model](docs/threat-model.md), [benchmarks](docs/benchmarks.md).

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
