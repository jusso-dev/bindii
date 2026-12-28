# Operator guide

How to deploy, roll out, tune and run Bindii in production. For the design see [architecture.md](architecture.md), for risks see [threat-model.md](threat-model.md), and for every setting see [configuration.md](configuration.md).

## Deployment modes

| Mode | Use it when | Start here |
| --- | --- | --- |
| **Standalone reverse proxy** | Bindii sits between your load balancer (or the Internet) and the application. Full feature set. | Packages (`.deb`, `.rpm`) with systemd, the container image, or the Helm chart |
| **Embedded middleware** | A Go service embeds Bindii as `net/http` middleware (or the Gin and Echo adapters). No extra hop. | [proxy.md](proxy.md), Embedding |
| **Sidecar** | Kubernetes, one Bindii per application pod, listening in front of the app container on localhost. | The Helm chart's values as a template, or the container image added to your pod |
| **Bouncers with an existing proxy** | You keep Nginx, Caddy, Traefik, Cloudflare or AWS WAF at the edge and enforce Bindii's decisions there, or block at L3/L4 with nftables. | [decisions.md](decisions.md), Bouncers |

These combine. A common production layout is Bindii as the reverse proxy plus the nftables bouncer on the same host, so addresses Bindii blocks are dropped in the kernel before they reach any listener. With the defaults these are your own blocks and those of feeds: what Bindii notices itself gets a challenge or the tarpit ([What bouncers enforce](decisions.md#what-bouncers-enforce)). That needs visitors to connect to this host themselves: behind a load balancer or CDN, all packets come from that, and the nftables bouncer blocks nobody ([decisions.md](decisions.md)).

### Packages and systemd

```sh
sudo apt install ./bindii_<version>_linux_amd64.deb      # or: sudo dnf install ./bindii_<version>_linux_amd64.rpm
sudoedit /etc/bindii/bindii.yaml                        # upstream.url, server.listen, server.trusted_proxies
sudo bindii config validate
sudo systemctl enable --now bindii
sudo usermod -aG bindii "$USER"                         # CLI access; log in again for it to apply
bindii status
```

The package creates a `bindii` system user, installs `/usr/bin/bindii`, the hardened unit `/usr/lib/systemd/system/bindii.service` and `/etc/bindii/bindii.yaml`. It does not start the service. Commands that talk to the running daemon (`status`, `decisions`, `allowlist`, `tarpit`, `decoys`, `scenarios reload`) go through its socket and work for any member of the `bindii` group. `bindii bouncers`, `bindii rollout` and `bindii feeds update` / `rollback` work on the state directory directly, so run them with `sudo`, for example `sudo bindii rollout report`. They then act as the user that owns the state, and leave no files that the service cannot read (in a container whose root may not change users, they say so). Packages are signed through the release's checksum file; verify before installing ([verify.md](verify.md)).

**File permissions:**

| Path | Owner | Mode | Notes |
| --- | --- | --- | --- |
| `/etc/bindii/` | `root:bindii` | 0750 | |
| `/etc/bindii/bindii.yaml` | `root:bindii` | 0640 | Readable by the service, writable by root only. Kept on upgrade and removal (a conffile) |
| Secrets the daemon reads (feed keys, the metrics bearer token) | `root:bindii` | 0640 | Or `bindii:bindii` 0600. Point `*_file` settings at them; never put secrets in `bindii.yaml`. Bindii refuses a token file readable by others |
| The nft bouncer key (`/etc/bindii/nft.key`) | `root:root` | 0600 | systemd passes it to the bouncer with `LoadCredential` |
| `/var/lib/bindii/` | `bindii:bindii` | 0750 | Created by systemd (`StateDirectory`). The admin token inside is 0600 |
| `/run/bindii/` | `bindii:bindii` | 0750 | Created by systemd (`RuntimeDirectory`); the group must be able to traverse it |
| `/run/bindii/admin.sock` | `bindii:bindii` | 0660 | The CLI's transport. The package sets `admin.socket_group: bindii`, so members of the `bindii` group can use the CLI; anyone in it has full control of Bindii |

**Hardening.** The unit runs Bindii as `bindii` with no new privileges, a read-only view of the system, private `/tmp` and devices, a system call allowlist (`@system-service` minus privileged and resource calls), no write-execute memory, and only the address families it needs. Check it on your host:

```sh
systemd-analyze security bindii.service
```

The shipped unit scores 1.4 ("OK"). The only capability it keeps is `CAP_NET_BIND_SERVICE`, needed solely to bind ports below 1024. If Bindii listens on a high port (the default `:8080`), drop it:

```sh
sudo systemctl edit bindii
# [Service]
# CapabilityBoundingSet=
# AmbientCapabilities=
```

`systemctl reload bindii` validates the configuration and then sends SIGHUP; an invalid file is refused and Bindii keeps running on the previous one. Some keys need a restart ([configuration.md](configuration.md), Hot reload).

The nftables bouncer is a separate package (`bindii-bouncer-nft`) with its own unit, which runs as a dynamic user holding only `CAP_NET_ADMIN`. Create its key, store it, then enable it:

```sh
sudo bindii bouncers add nft \
  | sudo install -m 0600 -o root -g root /dev/stdin /etc/bindii/nft.key
sudo systemctl enable --now bindii-bouncer-nft
```

### Containers

```sh
docker run -d --name bindii -p 8080:8080 --stop-timeout 35 \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /run/bindii:uid=65532,gid=65532,mode=0750 \
  -v bindii-state:/var/lib/bindii \
  -e BINDII_UPSTREAM__URL=http://app:3000 \
  ghcr.io/jusso-dev/bindii:<version>
docker exec bindii bindii status
```

- `ghcr.io/jusso-dev/bindii` is a static binary on distroless (`static-debian12:nonroot`): no shell, no package manager, UID 65532, about 11 MB, for linux/amd64 and linux/arm64.
- The image has a built-in `HEALTHCHECK` (`bindii healthcheck`, which queries `/healthz` on the admin listener without a token).
- The default configuration in the image is in shadow mode with the admin listener on loopback inside the container. Mount your own at `/etc/bindii/bindii.yaml` or set `BINDII_` variables.
- When it is stopped, Bindii takes up to 15 seconds to finish requests and as long again to save its state. Docker kills a container after 10 unless `--stop-timeout` (in Compose, `stop_grace_period`) allows more.
- Mount a volume at `/var/lib/bindii`; without one, decisions and the admin token are lost with the container.
- Docker keeps what a container writes to stderr without any limit. `--log-opt max-size=50m --log-opt max-file=5` sets one for its default log driver, as the Compose example does.

The Compose quickstart in [deploy/compose](../deploy/compose/README.md) walks through a full shadow, canary and enforce cycle.

**The nftables bouncer image** (`ghcr.io/jusso-dev/bindii-bouncer-nft`) contains the bouncer and only the `nft`, `ipset` and `iptables` binaries with their libraries. It has no shell or package manager and is about 6 MB. It needs the host network and `CAP_NET_ADMIN`:

```sh
docker run -d --name bindii-nft --network host \
  --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true --read-only \
  -v bindii-nft-state:/var/lib/bindii-bouncer-nft \
  -v /etc/bindii/nft.key:/run/secrets/nft.key:ro \
  -e BINDII_API_URL=http://127.0.0.1:9876 -e BINDII_API_KEY_FILE=/run/secrets/nft.key \
  ghcr.io/jusso-dev/bindii-bouncer-nft:<version>
```

It runs as UID 0 inside the container, holding only `CAP_NET_ADMIN`. A non-root user cannot hold the capability under `no-new-privileges`. Because every other capability (including `CAP_DAC_OVERRIDE`) is dropped, root in the container can read only files it owns, so the key must be `root:root` 0400 or 0600 on the host.

### Kubernetes (Helm)

```sh
helm install bindii deploy/helm/bindii \
  --set upstream.url=http://my-app:8080 \
  --set image.tag=<version>
```

The chart defaults are secure. The pods pass the **restricted** Pod Security standard, and the CI installs the chart into kind under it.

- **Security context:** non-root (UID 65532), read-only root filesystem, no privilege escalation, every capability dropped, and the RuntimeDefault seccomp profile.
- **Service account:** no service account token is mounted.
- **Probes:** they run `bindii healthcheck` inside the container, so the Admin API never leaves loopback.
- **Environment:** service links are disabled, because Kubernetes would otherwise inject `BINDII_*` variables for a Service named `bindii`.

Key values:

| Value | Default | Notes |
| --- | --- | --- |
| `kind` | `Deployment` | `DaemonSet` for one Bindii per node |
| `mode` | `shadow` | |
| `config` | `{}` | Merged into the generated `bindii.yaml`; unknown keys fail at start-up |
| `persistence.enabled` | `true` | A ReadWriteOnce PVC; the Deployment uses the `Recreate` strategy so one pod owns it |
| `existingSecret` | | Mounted read-only (0400) at `/etc/bindii/secrets`; refer to files from `config` |
| `metrics.enabled`, `metrics.serviceMonitor.enabled` | `false` | A separate metrics port with a bearer token from `existingSecret`; a ServiceMonitor for the Prometheus Operator |
| `ingress.enabled`, `httpRoute.enabled` | `false` | Put Bindii's Service behind your Ingress controller or Gateway |
| `networkPolicy.enabled` | `false` | Ingress to the proxy port only; egress to DNS and the upstream. Requires an upstream selector or CIDR. Add `extraEgress` for feeds, OTLP, webhooks or the collaboration service |
| `replicaCount`, `autoscaling.enabled` | `1`, `false` | More than one replica needs `persistence.enabled=false` and a common secret ([More than one Bindii](#more-than-one-bindii)); the chart refuses otherwise |
| `adminService.enabled` | `false` | Exposes the admin listener (Decision API) in the cluster with TLS from `adminService.tlsSecret`, for bouncers |
| `nftBouncer.enabled` | `false` | The nftables bouncer as a DaemonSet on the host network |
| `nftBouncer.actions` | `block` | What it blocks addresses for. Nothing that comes with Bindii blocks, so read [What bouncers enforce](decisions.md#what-bouncers-enforce) |

**Running Bindii behind an Ingress or Gateway.** Route your Ingress or HTTPRoute to Bindii's Service, and set `upstream.url` to your application's Service. Set `config.server.trusted_proxies` to your ingress controller's pod CIDR so Bindii takes the client address from `X-Forwarded-For`. Without it, every request appears to come from the ingress controller.

**The nftables bouncer in Kubernetes** blocks addresses in each node's kernel firewall. That needs `hostNetwork` and `NET_ADMIN`, which the restricted standard forbids. It also needs to reach Bindii's Decision API, which is on the admin listener and loopback by default.

1. Expose the admin listener inside the cluster with TLS. `adminService` makes Bindii listen on all interfaces with `admin.allow_remote` and admin TLS, and adds an `admin` port to a separate ClusterIP Service, `<release>-internal` (with the metrics port), so the proxy Service can be a LoadBalancer without publishing either. Every Admin API call still needs the admin token, and bouncer keys cannot reach the Admin API.

   Use a NetworkPolicy too. With `networkPolicy.enabled`, the chart requires `adminService.allowedFrom`, and only those peers may connect. The bouncer uses the host network, so a pod selector never matches it; use an `ipBlock` of your node CIDRs.

   ```sh
   # A certificate for bindii-internal.<namespace>.svc, for example from cert-manager, in Secret bindii-admin-tls.
   helm upgrade bindii deploy/helm/bindii --reuse-values \
     --set adminService.enabled=true --set adminService.tlsSecret=bindii-admin-tls
   ```

2. Create a bouncer key, as the service user inside the pod (`kubectl exec deploy/bindii -- bindii bouncers add nft`), and store it in a Secret in the bouncer's namespace.

3. Install the bouncer from the same chart into a namespace labelled for the privileged standard, trusting the admin CA:

   ```sh
   kubectl create namespace bindii-node
   kubectl label namespace bindii-node pod-security.kubernetes.io/enforce=privileged
   kubectl -n bindii-node create secret generic nft-key --from-file=nft.key=./nft.key
   kubectl -n bindii-node create configmap bindii-admin-ca --from-file=ca.crt=./ca.crt
   helm -n bindii-node install bindii-nft deploy/helm/bindii --set proxy.enabled=false \
     --set nftBouncer.enabled=true --set nftBouncer.keySecret=nft-key \
     --set nftBouncer.apiURL=https://bindii-internal.<namespace>.svc:9876 --set nftBouncer.caConfigMap=bindii-admin-ca
   ```

The bouncer runs as root inside its container, holding only `NET_ADMIN`, with a read-only root filesystem and no privilege escalation. It blocks traffic to every workload on the node, not only Bindii.

### More than one Bindii

Several instances can stand behind one load balancer. Give them the same secret:

```sh
openssl rand -hex 32 > correlation.key   # one file for all, readable by the service user only
```

```yaml
identity:
  correlation:
    secret_file: /etc/bindii/correlation.key
```

With it they accept each other's challenge passes, recognise each other's canary values, and agree on correlation keys and on who is in the canary share. Otherwise each creates a secret of its own in `state.data_dir`, and a visitor who has passed the challenge at one gets it again from the next.

Everything else is separate. Each instance sees only the requests it gets, makes its own decisions and scores, and has its own `bindii status` and rollout report. It takes longer to notice an attacker whose requests go to all of them, and a decision made by hand has to be made at each. If the load balancer can send a client to the same instance each time (by source address, for example), that helps with both.

When an instance stops, the load balancer may need a few seconds to notice and send it no more requests. `server.shutdown_delay` lets it go on until then. The Helm chart sets 5 seconds where other pods can take over.

A load balancer that keeps connections open has to give them up before Bindii does, which is after 120 seconds. If yours keeps them longer, raise `server.idle_timeout`: on Google Cloud, to `620s`.

Do not let instances share a `state.data_dir`. The decision database is SQLite, which does not support use by several machines over a network file system.

## Safe rollout

Never start in enforce mode. The path below keeps every early mistake invisible to users.

1. **Shadow for at least 72 hours** (`mode: shadow`, the default everywhere). Bindii detects and records what it *would* do, and changes nothing. 72 hours covers a weekly cycle's busiest days and your batch jobs. `rollout.min_shadow_period` (default 72h) makes Bindii warn if you enforce sooner.
2. **Review.** Run `bindii rollout report`. Look at:
   - would-be actions by scenario;
   - the top affected addresses, networks, paths and user agents;
   - allowlisted clients that would have been hit;
   - the possible false positives: clients that would have been enforced and then behaved normally.

   Allowlist or tune anything legitimate (below), then watch another day.
3. **Canary** (`mode: canary`, `rollout.canary_percent: 5`). Enforce for a stable slice of clients, keyed by correlation key by default, and shadow for the rest. Raise the percentage in steps (5, 25, 50) while watching the report, your error rates and support tickets.
4. **Enforce** (`mode: enforce`).

The automatic rollback breaker stays on throughout ([rollout.md](rollout.md), Automatic rollback). If the would-be enforcement rate jumps above `rollback.max_block_rate` or its multiple of the trailing baseline, Bindii forces shadow mode by itself and alerts. `bindii rollout status` shows it; `bindii rollout resume` clears it once you have looked.

With the Compose quickstart or Helm, change mode with `BINDII_MODE` or `--set mode=...`. With packages, edit `mode` in `bindii.yaml` and run `systemctl reload bindii`.

## Allowlisting

Allowlists skip enforcement and keep the client out of shared signals ([rollout.md](rollout.md), Allowlisting).

- **Search crawlers:** `allowlist.verified_bots` is on by default. Google, Bing, Apple and DuckDuckGo crawlers are verified with forward-confirmed reverse DNS, never by user agent alone. Signed agents can use Web Bot Auth.
- **Monitoring and uptime checks:** add their source CIDRs to `allowlist.cidrs`, or their health paths to `allowlist.paths` (`/healthz` and `/readyz` are there by default).
- **Partners and internal services:** CIDRs (or `cidr_files` for long lists) and ASNs. A user agent entry must name the networks it is trusted from; a user agent alone is never trusted.
- **Your own scanners:** allowlist their addresses for the scan window.

`bindii allowlist check <ip>` shows whether an address is allowlisted and by which rule.

## Tuning scenarios and thresholds

- Start from the rollout report: a scenario that dominates would-be actions with possible false positives is the one to tune.
- **Scenario overrides:** list a scenario in `scenarios.disabled`, or change its decision in `scenarios.overrides` (for example `decision: { action: log }` to observe a rule without enforcing it) ([scenarios.md](scenarios.md)). `bindii scenarios test <scenario> <events.jsonl>` replays recorded events against a scenario before you change production.
- **Behavioural scoring:** detector weights and the `challenge`, `tarpit` and `block` thresholds are in `scoring` ([scoring.md](scoring.md)). The shared-IP cap keeps mixed-user addresses below block on IP-only evidence.
- **Deception:** decoys are enabled only where your upstream answers 404 for unknown paths, so a catch-all router disables them. Add decoys that fit your stack ([deception.md](deception.md)).
- **Package repositories** answer 404 many times a minute, because build tools ask each repository for everything. Bindii knows how pip, Composer, Go, Maven, Gradle and NuGet ask, and takes the names of packages for one path. A Maven repository needs `maven`, `repository`, `artifactory`, `nexus`, `releases` or `snapshots` in its address for that. It does not notice either if somebody tries out names in such an index, so have it ask for a password if the names are secret. For other tools, allowlist the paths of the repository, or the networks that build. No program can solve the challenge that they would get.
- **Object storage and file shares** (S3, WebDAV) work with the usual clients. Some programs ask for many files that are not there before they copy the first one: `rclone copy` with `--no-traverse` or `--files-from`, and scripts that look for each object. Thirty within a minute match `agentic-rapid-enumeration`. Allowlist the machines that do that, or the paths of the storage, or let rclone list the folders.
- **Measure changes** with the adversarial harness against your settings ([benchmarks.md](benchmarks.md)).

## Feed management

Subscribe to signed feeds in `feeds.sources` with the publisher's Ed25519 key ([feeds.md](feeds.md)). New versions activate in shadow first and are promoted automatically unless they cause a spike.

- `bindii feeds list` shows sources, versions and state.
- `bindii feeds update [source]` polls now.
- `bindii feeds rollback <source>` reverts to the previous version and removes the bad version's decisions.

**Offline and air-gapped hosts:** download and verify bundles on a connected machine (`bindii feeds verify --key ...`), copy them into the source's incoming directory, and run `bindii feeds update <source>`. The same verification and staging apply.

## Incident response

| Situation | Action |
| --- | --- |
| Legitimate users are being blocked | `bindii decisions list` / `bindii decisions inspect <ip>` to find the decision and its scenario; `bindii decisions delete <id>`; then allowlist or tune. For a wide problem, switch to shadow (`mode: shadow`, reload) while you investigate. Bindii's breaker may already have done this (`bindii rollout status`). |
| A deployment broke a form or an API | People who send a broken form again and again with different content look like an attacker who learns from errors, above all if they share one address. After the fix, remove what `bindii decisions list` shows for `bindii/agentic-probe-mutate-retry` and `bindii/agentic-proxy-rotation`. If the fix takes longer, set the action of both to `log` in `scenarios.overrides` until then and reload. |
| An attack is under way and Bindii is in shadow or canary | Block by hand: `bindii decisions add --scope ip --value 203.0.113.7 --action block --duration 4h --reason "..." --enforce-in-shadow`. Manual decisions with `--enforce-in-shadow` apply in every mode, reach the bouncers and are never evicted. |
| A feed is poisoned | `bindii feeds rollback <source> --reason "..."`; remove the source from configuration if needed. |
| A feature misbehaves | Turn it off in configuration and reload: `deception.enabled: false`, a scenario's action to `log`, `collab.enabled: false`, `feeds` sources removed. `inspection.fail_mode: open` (the default) lets traffic through if inspection fails. |
| Bindii itself is the problem | Bypass it at the load balancer and point traffic at the upstream. Decisions persist in the state directory for when it returns. |
| Investigating | `bindii support bundle` collects version, configuration (with secrets redacted), status and recent events ([admin.md](admin.md)). The audit log records every administrative change. |

## Releases and images

The images `bindii` and `bindii-bouncer-nft` must be public, so anonymous pulls (the Compose file, the chart defaults, `docs/verify.md`) work. The release workflow's `verify` job pulls them without logging in. If it reports that one is not publicly pullable, which can happen the first time a package is published, make it public in the package's settings and re-run that job.

If a release fails after its images are pushed (a later attestation, scan or verification step fails), the `latest` tag may point at an image without every attestation. Retag `latest` to the previous release's digest (`docker buildx imagetools create -t ghcr.io/jusso-dev/bindii:latest ghcr.io/jusso-dev/bindii@sha256:<previous>`). Mark the GitHub release as a prerelease or delete it, fix, and tag again. Prerelease tags (`v0.2.0-rc.1`) never move `latest`, so use one to rehearse a release.

## Windows

The releases have `bindii`, `bindii-bouncer-http` and `bindii-bouncer-cloud` for Windows as well (the firewall bouncer is for Linux). They work like on other systems, except for this:

- **Paths:** set `state.data_dir`, and give the configuration with `--config`. The defaults are paths of Linux.
- **The CLI** talks to `server.admin_listen` with the token in the state directory, because there is no admin socket.
- **Permissions:** Bindii does not check who may read its files. Restrict the folders to the account that it runs as.
- **Service:** `bindii serve` is a console program. Start it with a service wrapper or the Task Scheduler. Changes of the configuration are noticed as usual; there is no `SIGHUP`.
- **Logs:** Windows does not let anybody rename a file that is open, so other programs cannot rotate the logs while Bindii runs. Let Bindii do it with `max_size_mb` ([observability.md](observability.md#siem-decision-logs)).

## Upgrades and backups

**Upgrades.** Read the release notes and what changes for you ([upgrading.md](upgrading.md)), and verify the release ([verify.md](verify.md)).

- **Packages:** install the new package. The service restarts onto it if it was running, and the configuration is kept.
- **Containers:** pull the new tag (or better, its digest) and recreate.
- **Helm:** `helm upgrade` with the new `image.tag`.

Configuration is validated at start-up, so a key removed in a new release stops the daemon with a clear error rather than being ignored. Run `bindii config validate` with the new binary first.

**Image and base updates.** Images pin their base by digest. New Bindii releases pick up refreshed bases; you do not need to rebuild.

**Backups.** Everything stateful is in `state.data_dir` (`/var/lib/bindii`):

| File | Contents | Back up? |
| --- | --- | --- |
| `decisions.db` (SQLite, WAL mode) | Decisions, bouncer key hashes | Yes |
| `admin.token` | Admin API token | Yes, as a secret |
| `admin-audit.log` | Audit trail | Yes, or ship to your SIEM |
| `feeds/` | Installed feed versions and state | Optional (re-fetched) |
| `collab/node.key` | Collaboration node identity | Yes, as a secret, if you share signals |
| `rollout.report.json`, `rollout.state.json` | Shadow report and breaker state | Optional |
| `correlation.secret` | Secret behind correlation keys and challenge passes | Yes, as a secret |

Back up a consistent copy of the SQLite database with its own backup command while Bindii runs:

```sh
sqlite3 /var/lib/bindii/decisions.db ".backup '/backup/decisions.db'"
```

Alternatively, stop Bindii briefly and copy the directory.

To restore, stop Bindii, put the files back with `bindii:bindii` ownership, and start it. If you restore only `decisions.db`, delete `decisions.db-wal` and `decisions.db-shm` first: they belong to the database that was there, and after a crash SQLite would write what is in them into the restored one, which can damage it.

**Damaged state.** Bindii logs a damaged or unreadable state file and, where it can, runs without it:

| File | What happens | What to do |
| --- | --- | --- |
| `decisions.db` | With `inspection.fail_mode: open`, Bindii starts without it. Stored decisions are not enforced, new ones are lost on restart, and the Decision API answers 503. Bouncers then keep the decisions they have until those expire, except ones set to fail closed, which deny everything after three resync intervals. `bindii status` shows `decisions` as degraded, `bindii_decision_database_up` is 0 and the `decision_database_unavailable` alert fires. With `closed`, Bindii does not start. | Stop Bindii and move `decisions.db`, `decisions.db-wal` and `decisions.db-shm` away. Put a backup of `decisions.db` in their place, or without one, create new bouncer keys after the start. |
| `decisions.db`, if the disk is full or it cannot be written | Stored decisions are enforced, and new ones as well, but they are lost if Bindii stops. `bindii status` shows `decisions` as degraded, `decisions add` warns, and the `decision_database_unavailable` alert fires. | Free the disk. Bindii notices within seconds, and saves what it has. |
| `feeds/<source>/state.json` | At start, the feed's content and decisions are removed. The feed is not updated until the file is repaired, and `bindii feeds list` and the `feed_update_failed` alert show it as failing. If the file is damaged while Bindii runs, the version in use stays until the restart, without expiry or rollback. | Restore the file, or delete it to install the feed afresh. Deleting it forgets which versions were rolled back, and the next version may be older than the last. |
| `rollout.state.json` | An active rollback is forgotten, and the shadow period starts again. The damaged file is kept as `rollout.state.json.damaged`. | Look in it, or in the log, for a rollback before leaving enforcement on. |
| `rollout.report.json`, `collab/queue.json` | The shadow report starts again; signals waiting to be sent are lost. | Nothing. |
| `correlation.secret` | A shorter or unreadable secret is replaced by a temporary one, so at every restart clients get new correlation keys: decisions on them stop matching, and passed challenges are asked again. | Restore it, or delete it to have a new one created. |
| `admin.token`, `admin-audit.log` | Bindii does not start when it cannot read the token or write the audit trail. | Fix the permissions, or delete an empty token file to have a new one created. |

## Privacy

Bindii processes personal data: client IP addresses, and identifiers derived from requests.

- **What is logged.** The decision log records, for each detection and decision:
  - the client address;
  - the correlation key, which is a salted hash of the client's fingerprint, not the fingerprint;
  - the JA4 and HTTP/2 fingerprints;
  - the method, path and user agent;
  - the scenario, score, action and outcome.

  With `privacy.hash_client_ip: true`, client addresses in decision logs, traces and alerts are replaced with a keyed, non-reversible hash ([observability.md](observability.md)). The process log (`logging`) still carries addresses at `info`; set `logging.level: warn` if it goes to the same place. Paths and user agents are logged as sent (sanitised against log injection). Request bodies, cookies, authorisation headers and query values are never logged. Session tokens are reduced to daily-salted hashes in memory and never stored.
- **What is kept.**
  - Behavioural state is held in memory, bounded, and swept after 30 minutes idle.
  - Decisions persist until they expire.
  - Canary values are per-client and expire.
  - Logs are kept for as long as your logging pipeline keeps them.
- **What collaboration shares.** Nothing unless you opt in. When you do, Bindii shares the address, the ASN and a coarse fingerprint for clients caught by decoys, canaries or high-confidence detections, plus your node's identity. Allowlisted clients are never shared. The exact list, and the GDPR and Australian Privacy Act considerations, are in [collab.md](collab.md), Privacy. `bindii collab preview` shows what would be sent.
- **Your obligations.** Mention security monitoring and any sharing in your privacy notice, record your lawful basis (usually legitimate interests in protecting the service), and set retention for decision logs in your SIEM.
