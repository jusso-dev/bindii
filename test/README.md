# Tests

Integration tests, the adversarial harness and the load test live here.

- `integration/`: nftables and Nginx bouncer tests (`-tags integration`, needs root).
- `smoke/`: builds and starts the real programs, as an operator does. CI runs it on Linux, macOS and Windows.
- `harness/`: the adversarial AI-agent harness. `upstream/` is the dummy app, `actors/` the benign and adversarial actors, `report/` the metrics, `run/` the runner, `profiles/` the traffic profiles and `baselines/` the stored regression baselines. See [docs/benchmarks.md](../docs/benchmarks.md).
- `bench/`: the oha load test.

## Harness

```sh
go run ./test/harness/cmd/bindii-harness run --profile test/harness/profiles/ci.yaml --out harness-report --baseline test/harness/baselines/ci.json
```

The harness refuses non-local targets unless `--allow-remote` is set. CI runs the `ci` profile on every push. The nightly workflow runs the `mixed` and `enforce` profiles, load tests, memory tests and a soak run.

## Load test

`test/bench/loadtest.sh` starts a local upstream and Bindii, then uses [oha](https://github.com/hatoo/oha) to report p50, p95 and p99 latency for direct and proxied requests and the added latency, either at fixed rates (`RATES="1000 5000 20000"`) or in a closed loop. CI runs it at 1k and 5k rps in the non-blocking `bench` job; the nightly workflow adds 20k rps.
