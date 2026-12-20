# Bindii

Bindii is a lightweight, open-source behavioural firewall written in Go. It detects and blocks AI-driven and agentic attacks at Layer 7 and Layer 3/4.

Bindii is named after the bindii, the small Australian burr whose sharp spines catch anything that walks over it.

## Why

Signature WAFs inspect one request at a time. Autonomous offensive agents don't need a single perfect payload: they probe, mutate encodings, read error responses and retry at machine speed, often rotating through proxies. Bindii tracks behaviour across requests and identities instead.

## Planned features

- Standalone L7 reverse proxy and embeddable `net/http` middleware
- Client identity from JA4, HTTP/2 fingerprints, ASN and correlation keys that follow clients across rotating IPs
- Stateful behavioural scoring and declarative YAML scenarios for agentic attack patterns
- Decoy routes, canary values and slow-drip tarpits
- Shadow, canary and enforce rollout modes with allowlists and automatic rollback
- Local Decision API with L3/L4 (nftables) and L7 bouncers
- Ed25519-signed, self-updating threat intelligence and scenario feeds
- Opt-in collaborative signals with anti-poisoning controls

## Status

Early development. Nothing is implemented yet. The build roadmap is tracked in the issues:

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

## Licence

Apache-2.0. See [LICENSE](LICENSE).
