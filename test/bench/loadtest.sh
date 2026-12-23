#!/usr/bin/env bash
# Measures added latency of the Bindii proxy under concurrent load with oha.
# Starts a local upstream and Bindii, then runs oha against both and prints
# p50/p95/p99 for each. Requires oha on PATH and a built bindii binary.
set -euo pipefail
BIN=${BIN:-./bindii}
RPS_DURATION=${DURATION:-15s}
CONC=${CONCURRENCY:-32}
work=$(mktemp -d)
pids=()
# Bindii writes its state snapshot into $work/data while it drains after
# SIGTERM, so stop every child and wait for it to exit before removing the
# directory; otherwise rm races with the final writes. Escalate to SIGKILL
# after STOP_TIMEOUT seconds (above the 15 s default shutdown_timeout).
# The script keeps its own exit status, not the cleanup's.
STOP_TIMEOUT=${STOP_TIMEOUT:-20}
cleanup() {
  local rc=$? p i
  set +e
  for p in "${pids[@]:-}"; do [ -n "$p" ] && kill -TERM "$p" 2>/dev/null; done
  for p in "${pids[@]:-}"; do
    [ -n "$p" ] || continue
    for ((i = 0; i < STOP_TIMEOUT * 10; i++)); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$p" 2>/dev/null; then
      echo "process $p did not exit within ${STOP_TIMEOUT}s, killing it" >&2
      kill -KILL "$p" 2>/dev/null
    fi
    wait "$p" 2>/dev/null
  done
  rm -rf "$work" || echo "warning: could not remove $work" >&2
  exit "$rc"
}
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

# RATES (for example "1000 5000 20000") runs each rate with oha's rate
# limit, reporting p50/p95/p99 at that rate; without it, one closed-loop
# run at CONCURRENCY measures throughput. MAX_ADDED_P99_MS fails the run
# when the added p99 at GATE_RATE (default 5000) exceeds it.
run() {
  local rate=$1 url=$2 out=$3
  if [ "$rate" = max ]; then
    oha --no-tui -z "$RPS_DURATION" -c "$CONC" --output-format json "$url" > "$out"
  else
    oha --no-tui -z "$RPS_DURATION" -c "$CONC" -q "$rate" --output-format json "$url" > "$out"
  fi
}
for rate in ${RATES:-max}; do
  run "$rate" http://127.0.0.1:18081/ "$work/direct.json"
  run "$rate" http://127.0.0.1:18080/ "$work/proxy.json"
  python3 - "$rate" "$work/direct.json" "$work/proxy.json" <<'PY'
import json, os, sys
rate = sys.argv[1]
d, p = (json.load(open(f)) for f in sys.argv[2:4])
def pct(j, k):
    return j["latencyPercentiles"][k] * 1000
print(f"rate {rate}: achieved direct {d['summary']['requestsPerSec']:.0f} rps, proxy {p['summary']['requestsPerSec']:.0f} rps, proxy success {p['summary']['successRate']*100:.2f}%")
for k in ("p50", "p95", "p99"):
    print(f"  {k}: direct {pct(d,k):.3f} ms, proxy {pct(p,k):.3f} ms, added {pct(p,k)-pct(d,k):.3f} ms")
gate = os.environ.get("MAX_ADDED_P99_MS")
if gate and rate == os.environ.get("GATE_RATE", "5000"):
    achieved = p["summary"]["requestsPerSec"]
    if achieved < 0.95 * float(rate):
        print(f"FAIL: proxy achieved {achieved:.0f} rps, below 95% of the {rate} rps the gate is for")
        sys.exit(1)
    if p["summary"]["successRate"] < 0.99:
        print(f"FAIL: proxy success rate {p['summary']['successRate']*100:.2f}% below 99%")
        sys.exit(1)
    added = pct(p, "p99") - pct(d, "p99")
    if added > float(gate):
        print(f"FAIL: added p99 {added:.3f} ms at {rate} rps exceeds {gate} ms")
        sys.exit(1)
    print(f"ok: added p99 {added:.3f} ms at {rate} rps within {gate} ms")
PY
done
