# Configuration

Bindii reads one strict YAML file. Unknown keys, wrong types and invalid values are all reported together with their YAML path and, where known, the line number.

```sh
bindii config validate /etc/bindii/bindii.yaml
```

Exit codes: `0` valid, `2` validation failure.

## Precedence

Lowest to highest:

1. Built-in defaults
2. The YAML file: `--config`, else the one `BINDII_CONFIG` names, else `/etc/bindii/bindii.yaml` if there is one. The daemon and the other commands look in the same places
3. Environment variables with the `BINDII_` prefix
4. CLI flags (for example `--log-level`)

`BINDII_CONFIG` is reserved: it names the configuration file and is not treated as a key.

Environment variable names map to YAML paths by lower-casing and replacing `__` with a dot: `BINDII_SERVER__LISTEN=:8443` sets `server.listen`. List values use YAML flow syntax: `BINDII_SERVER__TRUSTED_PROXIES='[10.0.0.0/8, 192.0.2.1]'`. An unknown setting is an error (commands that only talk to the running daemon ignore variables without a `__`). An empty variable counts as not set. To set an empty string, write two quotes as the value: `BINDII_ADMIN__SOCKET="''"`.

## Checking a file

`bindii config validate` applies every rule the daemon applies to the configuration, so a file that passes is not refused at start or on reload. It does not open the files the configuration names (certificates, `url_file`, allowlists, databases) or try the addresses: those belong to the machine Bindii runs on.

## File permissions

Configuration files may later hold references to secrets. Bindii refuses to start with a world-writable file and warns when the file is group-writable. Use mode `0640` or tighter.

## Hot reload

Bindii watches the configuration file's directory (so editor renames and Kubernetes ConfigMap swaps are seen), waits 500 ms for changes to settle, then parses and validates. Some changes come without an event: on a network file system, in a linked file, or in one that is mounted into a container by itself. So Bindii also looks into the file every 10 seconds. A file that is mounted by itself, as in the Compose quickstart, has to be written in place: many editors, `sed -i` and `git pull` put a new file in its stead, and the container goes on with the old one until it is restarted. Mount a directory if you change the file often. A valid file is swapped in atomically. An invalid file, or one that has become empty, is logged (rate-limited) and the last good configuration stays active. Sending `SIGHUP` triggers the same reload.

Not every key can change while running. Keys that are applied on reload today:

- `logging.level`, `mode`
- `challenge.*`
- `feeds.*` (sources, polling and activation settings)
- `rollout.*`, `allowlist.*` (an allowlist file that fails to load keeps the previous allowlist), `rollback.*`
- `upstream.*`, `server.trusted_proxies`, `server.proxy_protocol`
- `proxy.routes`, `proxy.max_request_body_inspect`, `proxy.response_header_timeout`, `proxy.idle_conn_timeout`
- `inspection.*`
- `deception.enabled`, `deception.decoys`, `deception.hit_action`, `deception.hit_decision_duration`, `deception.shadow_serve_decoys`, `tarpit.enabled`, `tarpit.llm_bait`, `responses.*` (canary settings and tarpit limits need a restart)
- `scenarios.dirs`, `scenarios.feed_dirs`, `scenarios.bundled`, `scenarios.disabled`, `scenarios.overrides`, `scenarios.max_feed_action` (scenario files are also watched for changes); `scenarios.enabled`, `budget`, `queue_size` and `max_keys` need a restart
- `scoring.enabled`, `scoring.keys`, `scoring.thresholds`, `scoring.weights`, `scoring.shared_ip`, `scoring.session_cookie`
- `identity.ja4_header`, `identity.forwarded_headers`, `identity.correlation.include_user_agent`, `identity.correlation.include_accept_language`; enrichment files reload when they change
- `collab.enabled` and `collab.share_signals` (off at any time, and on again if they were on at the start), `collab.community_feed`, `collab.receive_community_feed`, `collab.min_score`
- `observability.alerts.*`, `observability.decisions_log.format`, `observability.tracing.sample_ratio`, `observability.tracing.propagate_upstream`, `privacy.*`
- `tls.certificates`, `tls.min_version`

Other keys (listeners, `tls.enabled`, ACME, `proxy.h2c`, `proxy.redirect_http`, shutdown timeout and delay, log format and file) need a restart. When a reload changes one of them, Bindii logs a warning listing the keys. See [proxy.md](proxy.md) for the proxy, inspection and TLS settings, [identity.md](identity.md) for identity, enrichment and correlation, [scoring.md](scoring.md) for behavioural scoring, [scenarios.md](scenarios.md) for declarative scenarios, [deception.md](deception.md) for decoys, canaries and tarpits, [rollout.md](rollout.md) for rollout modes, allowlists and automatic rollback, [decisions.md](decisions.md) for the decision store, Decision API, challenge page and bouncers, [feeds.md](feeds.md) for signed threat intelligence and scenario feeds, [collab.md](collab.md) for opt-in collaborative signal sharing, [admin.md](admin.md) for the CLI, Admin API, audit log and dashboard, [observability.md](observability.md) for metrics, tracing, SIEM decision logs and alerting, [benchmarks.md](benchmarks.md) for the adversarial harness, latency and memory benchmarks, and [operator-guide.md](operator-guide.md) for deployment, rollout and operations.

YAML anchors and aliases work. Merge keys (`<<:`) are not supported by the strict schema check and are reported as errors.

## Schema

| Key | Default | Notes |
| --- | --- | --- |
| `server.listen` | `:8080` | Proxy listener, `host:port` |
| `server.admin_listen` | `127.0.0.1:9876` | Admin and metrics listener. Non-loopback requires `admin.allow_remote: true` and `admin.tls` |
| `server.shutdown_timeout` | `15s` | Drain deadline on `SIGINT`/`SIGTERM`. Exit code 1 if exceeded. Bindii then still saves its state, which takes up to 15 seconds when disks or receivers are slow, so let the service manager wait that much longer before it kills the process |
| `server.shutdown_delay` | `0s` | How long Bindii goes on serving after `SIGTERM` before it drains, at most `5m`. Set it if a load balancer in front needs time to notice that this instance is going away; until then it sends requests that would be refused. A second signal ends the wait |
| `server.idle_timeout` | `120s` | How long a client connection is kept without a request, `1s` to `1h`. Has to be longer than that of a load balancer in front, for example `620s` on Google Cloud (see [proxy.md](proxy.md), Timeouts) |
| `server.max_connections` | `0` | How many connections to keep open. Beyond that, those that wait for a request are closed, first those of whoever has most. `0` means as many as there is room for: a third of the memory that `state.max_memory_mb` and 224 MB for all else leave of the container, the service or the machine, at 64 KB each, and a fifth of the file descriptors. That is 1,536 in a container with 768 MB. If one of the two is unknown, as the memory is on macOS and Windows, it is 16,384 at most. See [proxy.md](proxy.md#connections) |
| `server.trusted_proxies` | `[]` | CIDRs or addresses allowed to set forwarding headers |
| `server.proxy_protocol` | `false` | Accept PROXY protocol v1/v2 from trusted proxies |
| `admin.allow_remote` | `false` | Opt-in for a non-loopback admin listener |
| `admin.tls.cert_file`, `admin.tls.key_file` | empty | Admin TLS. When set, the admin listener serves HTTPS and the key pair must load at startup. Required off loopback |
| `upstream.url` | `http://127.0.0.1:3000` | `http` or `https` with a host |
| `upstream.timeout` | `30s` | How long the application may take to begin its answer; after that the client gets a 504. The shorter of this and `proxy.response_header_timeout` (also `30s`) applies, so raise both for an application with slow requests. The answer itself may take as long as it needs |
| `mode` | `shadow` | `shadow`, `canary` or `enforce`. See [rollout.md](rollout.md) |
| `logging.level` | `info` | `debug`, `info`, `warn`, `error`. Reloadable |
| `logging.format` | `auto` | `json`, `text`, or `auto` (text when stderr is a terminal, otherwise JSON) |
| `logging.file` | empty | Empty means stderr |
| `logging.max_size_mb`, `logging.max_files` | `0`, `10` | At this size a new file is begun, and so many full ones are kept, as `file.1` (the most recent), `file.2` and so on. `0` means no limit |
| `state.data_dir` | `/var/lib/bindii` | |
| `state.max_memory_mb` | `256` | How much memory what Bindii knows about clients may take up, 32 to 65536: half of it for the behaviour score, and half for scenarios. Beyond that, whoever has not been seen for longest is forgotten (`bindii_state_evictions_total`). It is no limit for the whole process: that needs about 60 MB besides, and 100 MB while very many clients come, up to 110 MB for 200,000 decisions, up to 45 MB for the canaries in decoys, and 64 KB for each connection. A container should have 768 MB with the default, as in the Helm chart and the Compose example. If you limit the memory of the container or the service (`MemoryMax` in systemd), leave room for these ([benchmarks.md](benchmarks.md)) |

Durations use Go syntax such as `15s`, `2m` or `1h30m`. Bare numbers are rejected to avoid unit confusion.

## Logging

Logs use `log/slog`, JSON by default. Every line carries a `component` attribute and request-scoped lines add `request_id`. Values of `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` and `Proxy-Authorization` are always redacted.
