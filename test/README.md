# Tests

Integration tests and the adversarial harness live here (issue #13).

## Load test

`test/bench/loadtest.sh` starts a local upstream and Bindii, then uses [oha](https://github.com/hatoo/oha) to report p50 and p99 latency for direct and proxied requests under concurrency, and the added latency. CI runs it in the non-blocking `bench` job.
