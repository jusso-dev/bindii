# Upgrading

What an operator has to do or will notice. Everything else is in the pages that this one links to.

## From v0.1.0

Nothing has to be converted. The new version reads the state directory of v0.1.0, and v0.1.0 can go on with that of the new version: it skips the decisions it does not know and leaves them there.

### Before you upgrade

- **Watch the new version in shadow or canary mode first**, as at the first installation. It detects more than v0.1.0, and holds fewer people for what others did. [Rollout](rollout.md) says how.
- **Several replicas with Helm:** the chart refuses more than one replica with a shared volume, and in canary and enforce mode without a common secret, because visitors would have to pass a challenge again at each pod. The chart's README has the commands ([Several replicas](../deploy/helm/bindii/README.md#several-replicas)).
- **Settings that did nothing are errors or warnings now.** Run `bindii config validate` with the new binary before you restart. The `.deb` and `.rpm` packages do that: if the new version does not accept the configuration, they say why, and the old one goes on running until you have corrected it. With Compose, check before `up`, with the variables of the service: `docker compose pull bindii`, then `docker compose run --rm --no-deps bindii config validate`. It also warns about settings that switch protection off for everyone, such as `0.0.0.0/0` in `server.trusted_proxies`. The bouncers refuse arguments that they would have ignored.
- **Metrics on a remote admin listener** require the token of `observability.metrics.bearer_token_file`, or the admin token, if you have set one and `server.admin_listen` is not on loopback ([Observability](observability.md)). They were open to whoever could reach it. Give the token to what collects them there.
- **Exempt paths** (`allowlist.paths`) no longer cover a path that begins with two slashes, such as `//healthz`, because applications differ in where it leads ([Rollout](rollout.md#allowlisting)).
- **`CF-Connecting-IP`, `True-Client-IP`, `Client-IP` and the like** are passed on from `server.trusted_proxies` only, as `X-Forwarded-For` was already. If Bindii is behind a CDN or load balancer and your application reads one of them, list its networks there. Bindii itself needs that as well, to tell visitors apart. If one of these proxies does not set such a header, it should remove it from what visitors send ([Proxy](proxy.md#forwarding-headers)).
- **`X-Script-Name`** is passed on from `server.trusted_proxies` only. If one of these does not set it, it should remove it from what visitors send.
- **`SCRIPT_NAME` and `Daphne-Root-Path`** are not passed on any more, whoever sends them, because gunicorn and Daphne cut what they say off the path that Bindii has inspected. If a proxy in front of Bindii tells your application with one of them where it is mounted, set that in the application server instead (the environment variable `SCRIPT_NAME` of gunicorn, `--root-path` of Daphne) ([Proxy](proxy.md)).
- **Bindii inside your application** (`pkg/middleware`), with several replicas in canary mode: set `CorrelationSecret`, the same for all. Without it each has a random one now, so each selects other visitors for the canary, and together they hold more of them than `canary_percent` says. Until now they agreed on a selection that anybody could work out.
- **Bouncers** deny only `block` decisions unless told otherwise, as before, and none of the scenarios that come with Bindii blocks. They warn about it now, and the firewall and cloud bouncers have `--actions` as well ([Decisions](decisions.md#what-bouncers-enforce)).
- **Feeds** may not list internal networks (`192.168.0.0/16`, for example) any more. `bindii feeds list` shows a feed that is refused for that.
- **A site that used to run WordPress:** a visitor with an old bookmark for `/wp-login.php` hits a decoy. Leave that decoy out ([Deception](deception.md)).
- **Docker:** give the container more than the 10 seconds it has by default to stop (`stop_grace_period: 35s` in the Compose example).
- **Memory:** give a container 768 MB instead of 512, as the Helm chart and the Compose example do now. With less, an attack from many addresses can use it up, and the system ends Bindii then. With 512 MB, Bindii keeps only 341 connections open by default (`server.max_connections`).

### Once, after the upgrade

- Fingerprints (correlation keys) are made differently behind a proxy that ends TLS. Decisions that were made on a fingerprint before the upgrade do not find their client any more; those on addresses do.
- Visitors who have passed a challenge may have to pass it again.
- With `rollout.canary_key: ip`, visitors with IPv6 are selected anew for the canary, by their /64.

### What is decided differently

- **Five more scenarios.** `credential-guessing` answers sixty different wrong passwords from one address in ten minutes with a challenge, and `credential-batch` three requests that each try several. `object-enumeration`, `api-key-guessing` and `credential-retry` only log, because ordinary programs do the same: set `action: challenge` if yours do not ([Scenarios](scenarios.md)).
- **A fingerprint is not a person.** A decision for what a fingerprint did holds it at the addresses that took part (scope `client`). Others who have the same browser are asked to pass a challenge at most, and are left alone if they are known to visit. Where many people sign in, those who mistype their password are not taken for one client who guesses, whether they have the same browser or the same address. `scenarios.overrides.<name>.decision.others: tarpit` brings back the old behaviour.
- **Forms that are checked while somebody fills them in**, after each field or each few letters, no longer look like an attacker who tries things out ([Scenarios](scenarios.md#expressions), `evt.PayloadSimilar`).
- **The branches of a company**, all with the same browser, are not taken for one attacker who rotates addresses because of a few wrong forms, unknown codes, old links, or pages that are not for everybody ([Scenarios](scenarios.md), `agentic-proxy-rotation`).
- **An IPv6 host is one client** with all addresses of its /64, for scenarios, scores and the canary. A decision is for the /64 (scope `cidr`) once the host has used more than one address of it.
- **What other sites make a browser send** does not hold the visitor any more, nor does a picture that somebody has put on a page of your site ([Decisions](decisions.md)).
- **Open WebSockets and event streams end** when their client is blocked or sent to the tarpit.
- **Build tools** may ask a private repository for packages that it does not have, as pip, Composer, Go, Maven, Gradle and NuGet do with every package. The paths of these repositories no longer need to be on the allowlist for that ([Operator guide](operator-guide.md#tuning-scenarios-and-thresholds)).
- **Connections do not last for ever.** A response that its client does not read ends after a minute, or after ten if there are only a few, and beyond `server.max_connections` those that wait for a request are closed ([Proxy](proxy.md#timeouts)).
- **The automatic rollback** counts a client with ten requests at most in a window, so that one attacker cannot switch protection off. An address that connects directly from an internal network counts in full ([Rollout](rollout.md#automatic-rollback)).
- **Outages, broken pages and expired sessions** hold nobody by themselves, and neither do the usual clients of container registries, WebDAV, S3, Git, package managers, MCP servers and language models. [Scenarios](scenarios.md) lists what can still go wrong for each scenario.

If you raised thresholds or switched scenarios off because of false positives, it is worth trying the defaults again in shadow mode.

### New settings

| Key | What for |
| --- | --- |
| `upstream.preserve_host`, also per route | The application gets the visitor's `Host` header instead of its own address. Off by default, on in the configuration of new `.deb` and `.rpm` installations. Set it if the application builds links or redirects from `Host` ([Proxy](proxy.md)) |
| `server.shutdown_delay` | Goes on serving for a moment after `SIGTERM`, until the load balancer in front has noticed |
| `server.max_connections` | Limits how many connections are kept open, according to memory and file descriptors by default ([Proxy](proxy.md#connections)) |
| `server.idle_timeout` | Has to be longer than that of a load balancer in front |
| `scenarios.overrides.<name>.decision.others` | See above |
| `observability.decisions_log.max_size_mb`, `logging.max_size_mb` | Limits a log file. Set it if you write to one, because attackers decide how fast it grows ([Observability](observability.md#siem-decision-logs)) |

Your own scenarios can use `burst`, `cleared_by`, `spread` and `decision.others`, and new fields such as `evt.Rejected`, `evt.PayloadSimilar`, `evt.OftenRejected`, `evt.OftenAccepted`, `evt.MostlyAccepted`, `evt.Outage` and `evt.Guess` ([Scenarios](scenarios.md)). A scenario that counts errors with `evt.Status >= 400` works as before; with `evt.Rejected` it leaves alone what says nothing about the client.

### For programs that read Bindii's data

- Decisions have a new scope, `client`. Its value is an address or an IPv6 /64, `|`, and a correlation key, `embedded` or `pictures`. Only Bindii itself can enforce it: a bouncer of your own has to skip it.
- The status in the Admin API has `inspection`, `canary_reuse` and `warnings` as well, and a list of decisions that is cut off says so with `more` ([Admin](admin.md)).
- Automatic decisions with scope `cidr` for a /64 come from scenarios as well now, not only from feeds.
- The process log has at most 50 lines per second of each kind, and says in `log lines suppressed` how many it left out. The decision log is complete ([Observability](observability.md#process-log)).
