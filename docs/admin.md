# Operating Bindii: CLI, Admin API and dashboard

Bindii is managed with the `bindii` command. The command talks to the running daemon through the local Admin API. There is also a read-only status dashboard, served in the browser or shown in the terminal.

## Configuration

```yaml
server:
  admin_listen: "127.0.0.1:9876"     # loopback only unless admin.allow_remote and TLS
admin:
  socket: "/run/bindii/admin.sock"   # "" disables the socket
  socket_group: "bindii"             # group that may use the CLI (mode 0660)
  token_file: ""                     # default <state.data_dir>/admin.token (created 0600)
  audit_file: ""                     # default <state.data_dir>/admin-audit.log (0600, append-only)
  ui: true                           # read-only dashboard at /ui/ on the admin listener
  allow_remote: false
  tls:
    cert_file: ""
    key_file: ""
```

These settings need a restart.

### Access control

- **Unix socket (default for the CLI).** Anyone who can open the socket can use the full Admin API, so access is controlled by the socket's permissions. The socket is created with mode 0660 and owned by `admin.socket_group`. It is bound in a private directory, given its owner and mode there, and only then moved into place, so it is never reachable with looser permissions. Add operators to that group. A stale socket left by a crash (one that refuses connections) is replaced. A live socket, or one whose state is unclear, is never taken over or removed. If the socket cannot be created, Bindii logs an error and carries on without it.
  - **The socket's directory must be reachable by the group too.** When Bindii creates the directory itself (and on every later start), it gives it mode 0750 and `admin.socket_group`. A directory that already exists is left as it is. With systemd, let systemd create it:

    ```ini
    [Service]
    User=bindii
    Group=bindii
    RuntimeDirectory=bindii
    RuntimeDirectoryMode=0750
    ```

  - The CLI uses the socket only if it answers. If the socket is stale, or this user may not open it, the CLI falls back to the TCP admin listener with the token. If that fails too, the error says why the socket was skipped (for example, "add your user to admin.socket_group").
- **TCP (the admin listener).** Every Admin API request needs `Authorization: Bearer <token>`. After ten wrong tokens from one address in a minute, it may try once a second; until then its requests get `429`, even with the right token. All addresses of one IPv6 /64 together are limited in the same way after 180 wrong tokens in a minute. The Unix socket is not limited. The token lives in `admin.token_file`, which is created with a random value and mode 0600 if it does not exist. An existing token file is set to mode 0600 when it is loaded. The listener refuses non-loopback addresses unless `admin.allow_remote: true` and TLS are both configured. The CLI also refuses to send the token over plain HTTP to a non-loopback address.
- **Audit log.** Every mutating call is recorded in the audit log as JSON lines: an `attempt` line before anything changes, then a line with the change and its result. Both lines carry the same `id`. This includes calls the daemon refused (invalid input, unknown source) and unauthenticated attempts. Unauthenticated attempts are logged at most once a second per client address, 20 a second in total and 10,000 a day, so they cannot fill the disk. Each line records the time, the caller, the operation, the change and the result. The caller is:
  - for socket calls, the peer uid (and pid on Linux);
  - for TCP calls, the token holder and the remote address;
  - for attempts without a valid token, "unauthenticated" and the remote address.

  The file is opened append-only with mode 0600, and each record is synced before the call returns. Auditing fails closed: if the `attempt` line cannot be written and synced, the call is refused (503) before anything changes. On shutdown the audit log is closed only after the admin listeners have drained. Reads are not audited.

`/healthz`, `/metrics`, `/version` and the bouncer Decision API (`/v1/...`, see [decisions.md](decisions.md)) are served on the admin listener with their own rules. The Admin API lives under `/admin/v1/`, and the bouncer API keys do not grant access to it.

## CLI

Every command except `serve`, `completion` and `dashboard --tui` honours `--output json`. A test runs every command in JSON mode to keep it that way. Errors go to stderr; with `--output json` they are written as `{"error": "...", "code": N}`. The exit code tells success from failure.

Global flags:
- `--config`
- `--admin-url`: by default the CLI uses the socket, then `server.admin_listen` with the token.
- `--output table|json` (`-o`)
- `--log-level`

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Error |
| 2 | Validation failure (bad flags, configuration, or input refused by the daemon) |
| 3 | The daemon is unreachable |

```
bindii serve
bindii version
bindii config validate [file]
bindii status
bindii decisions list [--scope ip] [--origin feed] [--action block] [--include-expired] [--limit 100]
bindii decisions add --scope ip --value 203.0.113.7 --action block --duration 4h [--reason "..."] [--enforce-in-shadow]
bindii decisions delete <id> | --scope ip --value 203.0.113.7
bindii decisions inspect <ip|correlation key>
bindii scenarios list | validate [paths...] | test <scenario> <events.jsonl> | reload
bindii feeds list | update [source] [--local] | verify <bundle> | rollback <source>
bindii feeds keygen | build | sign | index | allow-downgrade   (publishing, see feeds.md)
bindii tarpit stats
bindii decoys list
bindii rollout status | report [--since 1h] | resume
bindii bouncers add | list | delete
bindii allowlist list | check <ip>
bindii collab status | preview
bindii support bundle [--out file]
bindii dashboard [--tui]
bindii healthcheck [--url URL] [--timeout 3s]
bindii completion bash|zsh|fish
```

Some commands work without a running daemon, because they read configuration or the state directory:
- `config validate`
- `scenarios list|validate|test`
- `feeds list|verify` and the publishing commands
- `rollout status|report`
- `bouncers`
- `collab`

`rollout report` prints the saved shadow report, covering everything since shadow data was last reset. `rollout report --since 1h` asks the running daemon for a recent window instead (up to 24 hours).

`feeds update`, `feeds rollback` and `rollout resume` go through the daemon when it is reachable, so the change is applied at once and audited. Otherwise they fall back to the state directory, where a running daemon picks the change up within seconds.

Values that come from traffic can be controlled by an attacker: paths, user agents, scenario names, reasons and feed errors. Before printing them, control characters, including terminal escape sequences, are shown as `\uXXXX`, so they cannot rewrite the terminal or break table layout. A test seeds such values and checks the table output of every read command for control characters.

### Health checks

`bindii healthcheck` requests `GET /healthz` on the admin listener and exits:

- 0 when it answers 200;
- 1 when it answers anything else;
- 3 when it cannot be reached.

It needs no token. Container images have no shell or curl, so the image `HEALTHCHECK`, the Compose quickstart and the Helm chart's probes all run it inside the container. A wildcard `admin_listen` is checked on loopback. With admin TLS it trusts `admin.tls.cert_file` in addition to the system roots. `--url` checks any address instead.

### Shell completion

```sh
bindii completion bash > /etc/bash_completion.d/bindii
bindii completion zsh  > "${fpath[1]}/_bindii"
bindii completion fish > ~/.config/fish/completions/bindii.fish
```

### Support bundle

`bindii support bundle` writes a `.tar.gz` (mode 0600) for bug reports. It contains:
- the version and platform;
- the effective configuration, with every token, key, salt, password and secret-looking value replaced by `[REDACTED]`;
- when the daemon is reachable, its status, scenarios, feeds, rollout, decoy, tarpit and allowlist reports.

Key and secret files are never read: only their paths appear. Review the bundle before you share it.

## Admin API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/admin/v1/status` | Version, uptime, mode, component health, 24 hour counters, decision counts, feeds, tarpit, rollback. The counters are by action, with `decoy` for requests that a decoy answered. `inspection` is there while requests are not inspected: `bypassed` if they pass, `refused` if they get a 503 (`inspection.fail_mode`) |
| GET | `/admin/v1/decisions` | List decisions (`scope`, `origin`, `action`, `include_expired`, `limit`, 100 by default). `more` is true if the limit has left some out. `passed` has the IDs of those that challenge an address where someone has passed |
| POST | `/admin/v1/decisions` | Add a manual decision (`scope`, `value`, `action`, `duration`, `reason`, `enforce_in_shadow`). The answer has a `warning` if decisions cannot be saved at the moment, for example because the disk is full |
| DELETE | `/admin/v1/decisions/{id}` | Delete one decision |
| DELETE | `/admin/v1/decisions?scope=&value=` | Delete every decision for a scope and value |
| GET | `/admin/v1/inspect/{ip or key}` | Decisions, effective decision, recent removals, allowlist verdict, behaviour and recent events for a client |
| GET | `/admin/v1/scenarios` | Loaded scenarios, match counts, load errors, and warnings about settings for scenarios that do not exist |
| POST | `/admin/v1/scenarios/reload` | Reload scenarios now |
| GET | `/admin/v1/feeds` | Feed sources, versions, phase, verification, last check and error |
| POST | `/admin/v1/feeds/update?source=` | Check one or all feeds now |
| POST | `/admin/v1/feeds/rollback?source=&reason=` | Roll a feed back |
| GET | `/admin/v1/tarpit` | Active connections, totals, top clients |
| GET | `/admin/v1/decoys` | Decoys and hit counts, canary reuse |
| GET | `/admin/v1/rollout` | Mode, canary percent, rollback state |
| POST | `/admin/v1/rollout/resume` | Clear forced shadow |
| GET | `/admin/v1/top?since=24h` | Top scoring clients, ASNs, scenarios and paths |
| GET | `/admin/v1/allowlist` | The active allowlist |
| GET | `/admin/v1/allowlist/check/{ip}` | Whether an address is allowlisted (address and network rules) |
| GET | `/admin/v1/events/stream` | Recent detections, decoy hits and decision changes as server-sent events |

Responses are JSON. Errors are `{"error": "..."}` with status 400 (invalid input), 401 (no or wrong token over TCP), 404, 409, 502 (a feed source failed) or 507 (decision store full).

## Dashboard

### In the browser

With `admin.ui: true`, the admin listener serves a read-only dashboard at `/ui/`. `bindii dashboard` prints its URL. Over TCP you sign in once with the admin token. This sets an HttpOnly, SameSite=Strict session cookie. The cookie is an HMAC of the token and the sign-in time, never the token itself. It is accepted for reads only, so the dashboard cannot change anything. The server rejects it after 12 hours, whatever the browser keeps.

For a remote server, tunnel the admin listener over SSH rather than exposing it:

```sh
ssh -L 9876:127.0.0.1:9876 server
```

The dashboard shows:
- the mode, and how many requests Bindii stopped, or would have stopped;
- what needs attention, if anything does: requests that pass without inspection, an automatic rollback, a scenario that does not load, a component that is not healthy, a feed that cannot be updated, a stolen canary that came back;
- active decisions, newest first, except those of feeds, which it counts. Open a client for the command that removes its decision. "Passed" means that someone at the address has solved the challenge, which is a sign of a browser and so of a real visitor;
- recent detections as they happen, with one row for all that a client was detected for in the same way;
- the clients and the scenarios with the most detections in 24 hours, and the scenarios that are off.

A part that has nothing to show is left out. The dashboard refreshes every 10 seconds and receives events live over SSE. When the daemon stops, open dashboard streams are closed, so they never hold up a graceful shutdown.

The dashboard is plain HTML, CSS and JavaScript embedded in the binary, with no CDN or third-party code. It is served with:
- `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'` (no inline scripts or styles);
- `X-Frame-Options: DENY`;
- `X-Content-Type-Options: nosniff`;
- `Referrer-Policy: no-referrer`.

Every value is rendered as text, never as markup, so a malicious path or user agent cannot inject script.

### In the terminal

`bindii dashboard --tui` shows the summary and what needs attention (as `bindii status` does), the most detected clients of the last hour and live events in the terminal. It refreshes every 2 seconds (`--interval`) and works over SSH. Press `q` or Ctrl-C to quit. Unless both input and output are a terminal, it prints one plain frame and exits.
