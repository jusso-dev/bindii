# Docker Compose quickstart

Runs Bindii in **shadow mode** in front of a small sample site, with hardened container settings:

- read-only root filesystem;
- every capability dropped;
- `no-new-privileges`;
- non-root;
- `tmpfs` for `/tmp`;
- only the proxy port published, on loopback.

You need Docker with Compose v2.

## 1. Start

```sh
cd deploy/compose
docker compose up -d
docker compose ps          # bindii should be "healthy" within about 15 seconds
curl http://127.0.0.1:8080/
```

To build Bindii from this checkout instead of pulling `ghcr.io/jusso-dev/bindii:latest` (to try local changes):

```sh
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

The page comes from the sample upstream (`upstream`, an unprivileged nginx serving `site/`), through Bindii. The upstream is not published; only Bindii can reach it.

To protect your own application instead, replace the `upstream` service, or point Bindii at it with `BINDII_UPSTREAM__URL` in `docker-compose.yml` and `upstream.url` in `bindii.yaml`.

## 2. Generate traffic

Browse normally, then behave like an automated agent:

```sh
curl -s http://127.0.0.1:8080/products.html > /dev/null
curl -s http://127.0.0.1:8080/.env                # a decoy: returns a convincing fake
curl -s http://127.0.0.1:8080/wp-login.php > /dev/null
for i in $(seq 1 40); do curl -s -o /dev/null "http://127.0.0.1:8080/api/items/$i"; done
```

`/.env` answers with fake credentials, including a canary key that Bindii recognises if it is ever presented again. That works because the sample site answers 404 for unknown paths, so Bindii's decoys are live.

## 3. See what Bindii would do

```sh
docker compose exec bindii bindii status
docker compose exec bindii bindii decisions list
```

The decisions list shows the decoy hits as `tarpit` decisions marked `shadow`: recorded, not enforced. Your requests went through untouched.

The read-only dashboard is at `/ui/` on the admin listener, which is on loopback inside the container. Print its address and use a tunnel if you want it in a browser:

```sh
docker compose exec bindii bindii dashboard
docker compose exec bindii bindii dashboard --tui    # the same overview in the terminal
```

After a minute, the shadow report summarises would-be actions, top clients and possible false positives:

```sh
docker compose exec bindii bindii rollout report
```

## 4. Move to canary, then enforce

In production, stay in shadow for at least 72 hours and review the report first ([operator-guide.md](../../docs/operator-guide.md), Safe rollout). For the quickstart:

```sh
BINDII_MODE=canary docker compose up -d     # enforce for a 5% slice of clients
docker compose exec bindii bindii status

BINDII_MODE=enforce docker compose up -d
docker compose exec bindii bindii status
curl -s -o /dev/null http://127.0.0.1:8080/.env    # a decoy, as in step 2
curl -m 40 -o /dev/null -w "%{http_code} in %{time_total}s\n" http://127.0.0.1:8080/
```

What was decided in shadow mode is never enforced, so it takes a new decoy hit to flag your client. From then on it is tarpitted. The last request is held open and dripped slowly rather than answered. Clear it:

```sh
docker compose exec bindii bindii decisions list
docker compose exec bindii bindii decisions delete <id>
```

## 5. Clean up

```sh
docker compose down -v      # -v also removes Bindii's state volume
```

## Settings used

The `bindii` service runs with:

```yaml
read_only: true
cap_drop: [ALL]
security_opt: [no-new-privileges:true]
user: "65532:65532"
tmpfs: [/tmp, /run/bindii]
```

Bindii starts once the application is healthy, so that it compares its decoys with one that is ready. If you put your own image in place of the sample, replace its `healthcheck` as well: the one here needs `wget` and a page at `/` on port 8080. Without one, write `depends_on: [upstream]` for `bindii`.

Its own health check is `bindii healthcheck` (the image has no shell). The configuration is `bindii.yaml`, mounted read-only. State (decisions, the admin token) is on the `bindii-state` volume.
