#!/usr/bin/env bash
# Measures added latency of the Bindii proxy under concurrent load with oha.
# Starts a local upstream and Bindii, then runs oha against both and prints
# p50/p99 for each. Requires oha on PATH and a built bindii binary.
set -euo pipefail
BIN=${BIN:-./bindii}
RPS_DURATION=${DURATION:-15s}
CONC=${CONCURRENCY:-32}
work=$(mktemp -d)
pids=()
cleanup() { for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; rm -rf "$work"; }
trap cleanup EXIT
# Local traffic must never go through an environment proxy.
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy

cat > "$work/upstream.go" <<'GO'
package main

import "net/http"

func main() {
	_ = http.ListenAndServe("127.0.0.1:18081", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
}
GO
(cd "$work" && go mod init upstream >/dev/null 2>&1 && go build -o upstream .)
"$work/upstream" &
pids+=($!)
cat > "$work/bindii.yaml" <<YAML
server:
  listen: "127.0.0.1:18080"
  admin_listen: "127.0.0.1:18082"
upstream:
  url: "http://127.0.0.1:18081"
logging:
  level: warn
state:
  data_dir: "$work/data"
YAML
chmod 600 "$work/bindii.yaml"
"$BIN" serve --config "$work/bindii.yaml" &
pids+=($!)
ready=0
for _ in $(seq 1 100); do
  if curl -fsS --max-time 1 http://127.0.0.1:18082/healthz >/dev/null 2>&1 && curl -fsS --max-time 1 http://127.0.0.1:18081/ >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.2
done
[ "$ready" = 1 ] || { echo "services did not start" >&2; exit 1; }

run() { oha --no-tui -z "$RPS_DURATION" -c "$CONC" --output-format json "$1" > "$2"; }
run http://127.0.0.1:18081/ "$work/direct.json"
run http://127.0.0.1:18080/ "$work/proxy.json"
python3 - "$work/direct.json" "$work/proxy.json" <<'PY'
import json, sys
d, p = (json.load(open(f)) for f in sys.argv[1:3])
def pct(j, k):
    return j["latencyPercentiles"][k] * 1000
for k in ("p50", "p99"):
    print(f"{k}: direct {pct(d,k):.3f} ms, proxy {pct(p,k):.3f} ms, added {pct(p,k)-pct(d,k):.3f} ms")
print(f"rps: direct {d['summary']['requestsPerSec']:.0f}, proxy {p['summary']['requestsPerSec']:.0f}")
PY
