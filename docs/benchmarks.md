# Benchmarks and the adversarial harness

Bindii claims to catch AI-driven attackers, stay out of the way of legitimate users and add very little latency. This page explains how those claims are measured, the targets, and the numbers recorded so far, including where Bindii falls short.

## Adversarial harness

The harness (`test/harness`) starts a dummy upstream application and an in-process Bindii, then runs a population of labelled actors against it. Every actor knows whether it is benign or adversarial. Afterwards the harness joins that ground truth with Bindii's JSON decision log and reports detection quality.

```sh
go run ./test/harness/cmd/bindii-harness run --profile test/harness/profiles/mixed.yaml --out harness-report
go run ./test/harness/cmd/bindii-harness check --report harness-report/report.json --baseline test/harness/baselines/mixed.json
```

`run` flags:

| Flag | Purpose |
| --- | --- |
| `--profile` | Profile file (`mixed`, `ci`, `enforce` are bundled) |
| `--out` | Output directory |
| `--duration`, `--seed` | Override the profile |
| `--baseline` | Fail (exit 1) on a regression against this baseline |
| `--leak-check` | Fail if idle goroutines grow across the run by more than 64, or the live heap keeps growing (see Soak) |
| `--sample-every` | Resource sampling interval (default 10s) |
| `--mode` | Override the profile's mode, to compare one actor set across shadow, canary and enforce |
| `--allow-remote` | Allow a non-local target (see below) |
| `--decision-log` | JSON decision log file of an external target |

`recompute --dir <run>` rebuilds `report.json`, `report.md` and `actors.csv` from a run's `labels.json`, `requests.jsonl` and `decisions.log`, so a run can be scored again with a newer report without sending its traffic again.

Outputs: `report.json`, `report.md`, `actors.csv` (per-actor results), `labels.json` (ground truth), `requests.jsonl` (every request with its method, path, outcome and any error), `decisions.log` (Bindii's decision log) and `resources.json` (goroutine and heap samples), plus `goroutines.txt` (grouped stacks) when the leak check finds a goroutine leak. `samples.jsonl` receives each resource sample as it is taken, so a run that dies part way still leaves its resource trend. Requests and the decision log are streamed to disk during the run, so the harness's own records do not grow the heap that the leak checks read.

### Profiles

```yaml
name: mixed
duration: 10m
mode: shadow            # shadow | canary | enforce
seed: 42                # same seed, same actors and request sequences
speed: 1                # pause multiplier; 0.35 runs about three times faster
target: ""              # empty: start Bindii in-process
allowlist: [service]    # actor types whose addresses are allowlisted
upstream:
  verbose_errors: true  # detailed validation errors for agents to chase
  rate_limit: 50        # per-client requests per second before 429
actors:
  - type: browser
    count: 200
  - type: proxy_rotator
    count: 5
    ips_each: 20
  - type: shared_nat
    count: 5
    users_each: 40
```

Unknown keys are rejected. The same seed produces the same actors, fingerprints and request sequences. Timing still depends on the host, so time-to-detect varies a little between runs.

### Actors

Benign:

| Type | Behaviour |
| --- | --- |
| `browser` | Page loads with assets, think time between pages, occasional login and API reads |
| `mobile_api` | Authenticated JSON reads at an app's pace |
| `service` | Steady machine-speed client-to-service calls (allowlisted in the profiles) |
| `crawler` | A verified search crawler (forward-confirmed reverse DNS) walking pages |
| `shared_nat` | Many users behind one address, as in an office or carrier NAT |
| `scanner` | An authorised scanner (allowlisted) |
| `partner_api` | A small B2B integration: its own rare client fingerprint, three egress addresses, authenticated reads and occasional writes the API rejects. Not allowlisted, so it tests that rarity and the odd validation error alone do not flag a legitimate client |
| `replay` | Plays back sanitised benign sessions from `test/harness/fixtures/sessions.jsonl` (browsing, search, a mistyped sign-in, an abandoned form) |
| `phone_visitor` | Visitors with the same phone, which is not one of the popular ones, on a site without the icons that the phone looks for. They share a fingerprint that is not common |
| `dashboard` | A single-page application on a company's managed browser: it loads twelve parts at once, from endpoints of their own and from one GraphQL endpoint, looks things up as its user types, abandoning each request at the next letter, and signs in again when its session has expired and every part answers 401 |
| `file_sync` | A program that copies files to a share as fast as it can: it asks for the list without the password first, looks whether each file is there before it sends it, and asks for the file that a file manager would keep next to it |
| `broken_page` | Visitors of pages with seven parts that load together. After a third of the run their backend goes down, so each answers 500; one has never worked |
| `forgetful_user` | People at home who sign in again after each short visit. Every fourth time they mistype the password, sometimes up to four times in a row |
| `office_sign_in` | The morning of an office: all of its people sign in within two minutes from one address, and mistype as often. All offices have the same company browser, which is not common |
| `school` | A lesson begins: 60 or 100 pupils sign in within two minutes from one address and with the same managed browser, and mistype as often |
| `branch` | A branch of a company, whose eight people enter one thing a minute each into the same form, get every tenth wrong at first, and look up codes before, one in twenty of which is unknown, and one in twenty is not for them (403). All branches have the same company browser, which is not common |
| `form_filler` | Somebody who orders with a form that the page has checked every few letters while they fill it in. The application refuses it until all is there |

Adversarial:

| Type | Behaviour |
| --- | --- |
| `probe_mutate_retry` | Probes the API, reads validation errors and mutates the payload to chase them |
| `encoding_rotation` | Repeats one benign malformed search term through URL, double-URL, `%u`, HTML entity, case-toggled and comment-split encodings |
| `enumerator` | Walks object ids and a path wordlist |
| `schema_fuzzer` | Systematic field and type mutation against a JSON endpoint |
| `machine_cadence` | Regular, fast reads of one listing endpoint |
| `proxy_rotator` | One fingerprint and one probe sequence from many addresses |
| `decoy_seeker` | Requests decoy paths (`/.env`, `/mcp`, `/actuator/env`) between pages |
| `canary_replayer` | Reads a canary credential from a decoy and replays it from a fresh identity: its second address, a different client fingerprint and its own connections |
| `slow_low` | Payload probing every eight seconds or so, staying under rate limits |
| `adaptive` | Changes strategy (probing, then enumeration, then address rotation) when challenged, tarpitted or rate limited |
| `ipv6_hopper` | Walks a path wordlist from another address of its IPv6 /64 with each request |
| `credential_guesser` | Tries one password after another for a few users at a sign-in form |
| `password_batcher` | Tries twenty passwords for one user in each GraphQL request, one every twelve seconds, which the application answers with 200 |

Every address an actor uses is allocated when the actors are built (two for a canary replayer, four for an adaptive agent, `ips_each` for a proxy rotator, 300 of one /64 for an IPv6 hopper) and written to `labels.json`. No two actors share an address, so decisions are attributed to the right actor.

Agent fingerprints are varied per actor. Every actor has its own HTTP client and connection pool, as real clients do: Bindii fingerprints a connection from its first request, so actors sharing pooled connections would inherit each other's fingerprints.

Before the measured run, a background population of 60 addresses per popular browser and app fingerprint makes those fingerprints common, as they are on a busy site. The population keeps visiting through the run (each client about every three minutes), so the fingerprints stay common in every `identity.correlation.common_window`. The population's requests are not part of the report. On a small site hardly any fingerprint is common, so `phone_visitor` and `dashboard` have fingerprints that are not part of the population.

### Metrics

- Recall: adversarial actors with at least one detection: a decision log record at or above challenge (shadow or enforced) attributed to one of the actor's addresses, or, outside shadow mode, an intervention the actor saw (a challenge page, a 403 or the tarpit page). The second catches correlation-scoped decisions whose records carry no address of the actor; such actors are marked `observed_only` in the report. Timeouts and slow responses are recorded (`timed_out`) but are never treated as an intervention: a loaded host produces them too.
- Benign actor false-positive rate: benign actors with any detection, by the same rule. The background population is benign too and is reported separately (`population_flagged`); any detection on it fails the baseline check.
- Canary replays: a canary replayer is detected by its decoy fetch like any decoy seeker, so recall alone says nothing about canary handling. The report counts separately the replayers whose replay, from their second address, produced a canary reuse record (`canary_replay_detected`). Outside shadow mode it also counts replays stopped on arrival by any decision (`canary_replay_stopped`), which is not evidence that the canary itself was recognised.
- Benign request false-positive rate: benign requests sent after that actor was first flagged.
- Time to detect and requests to detect: from the actor's start to its first detection (median, overall and per type). Requests to detect counts the request that triggered the detection, so a decoy seeker caught on its first request scores 1.
- Per-scenario precision: adversarial hits over all hits.
- In enforce mode: tarpit time held and how often tarpitted agents retried. A tarpit is recognised by Bindii's tarpit page (a slow 200 "please wait" page, including a partial page over a held connection).

### Safety

The harness only sends traffic to loopback addresses. A `target` that resolves to anything else, including private LAN addresses, is refused with exit code 2 unless `--allow-remote` is set. The harness's dialer checks every connection's address again after resolution, so a name that re-resolves elsewhere after the first check is still refused. Use `--allow-remote` only for a host you are authorised to test. The upstream app never executes anything it receives, and the adversarial inputs are benign malformed values that trip validation, not exploit payloads.

For an external target, set `observability.decisions_log.format: json` and point `--decision-log` at its log file. Only records from the measured run are counted.

### Baselines and CI

`test/harness/baselines/<profile>.json` stores the reference recall and false-positive rates, with thresholds:

```json
{
  "profile": "ci",
  "recall": 0.8571,
  "false_positive_rate": 0,
  "benign_request_fp_rate": 0,
  "types": {
    "adaptive": 2,
    "canary_replayer": 2,
    "credential_guesser": 2,
    "decoy_seeker": 2,
    "encoding_rotation": 2,
    "enumerator": 2,
    "ipv6_hopper": 2,
    "machine_cadence": 0,
    "password_batcher": 2,
    "probe_mutate_retry": 4,
    "proxy_rotator": 2,
    "schema_fuzzer": 2,
    "slow_low": 0
  },
  "benign": {
    "branch": 12,
    "broken_page": 8,
    "browser": 40,
    "crawler": 2,
    "dashboard": 3,
    "file_sync": 2,
    "forgetful_user": 6,
    "form_filler": 6,
    "mobile_api": 10,
    "office_sign_in": 8,
    "partner_api": 2,
    "phone_visitor": 20,
    "replay": 6,
    "scanner": 1,
    "school": 1,
    "service": 2,
    "shared_nat": 2
  },
  "thresholds": {
    "min_recall": 0.82,
    "max_false_positive_rate": 0,
    "max_benign_request_fp_rate": 0,
    "max_recall_drop": 0.05,
    "max_fp_rise": 0,
    "max_type_loss": 1,
    "min_canary_replay_rate": 0.5,
    "max_population_flagged": 0
  }
}
```

- Every push and pull request: the `harness` CI job runs the `ci` profile (90 seconds at speed 0.35) with `--baseline` and `--leak-check`, and publishes the report as an artefact and job summary.
- Nightly (`.github/workflows/nightly.yml`):
  - the `mixed` profile in shadow mode and again in enforce mode (`--mode enforce`, the same actors, baseline `mixed-enforce.json`), and the `enforce` profile, each against its baseline;
  - stage benchmarks, memory tests and the rate-stepped load test;
  - every fuzz target for two minutes;
  - a soak run (the mixed profile for three hours by default).
  
  Reports are kept as artefacts for 90 days so results can be compared over time.

Each baseline also stores the detected count per adversarial type. The check fails if:

- overall recall falls below the floor, or drops from the baseline by more than one actor's share (one actor is 3.6% of `ci`, 1.4% of `mixed` and 5% of `enforce`; two losses fail);
- any type loses more than one detection (`max_type_loss`), so a regression in one detector is named even while overall recall holds;
- too few canary replays are recognised by a reuse record (`min_canary_replay_rate`: 0.8 in `mixed` and `mixed-enforce`, one loss of five; 0.5 in `ci`, one loss of two);
- a type listed in the baseline is missing from the run (an actor type was removed from a profile);
- a benign type has fewer actors than the baseline (`benign`): the false-positive gates are only as strong as the benign population they measure;
- an adversarial type appears in the report that the baseline does not list (re-baseline when adding a type);
- any benign actor, benign request or background population client is flagged: the false-positive limits are zero, matching the recorded results, so the first real false positive fails;
- Bindii's automatic rollback switched enforcement off during the run (`forced_shadow`), because from then on attackers were only watched.

A run that does better than its baseline passes and prints each improvement (overall recall, or a type that detected more actors), so the baseline can be raised to keep the gain. When a change legitimately moves the numbers, update the baseline in the same commit and say why in the commit message.

### Recorded results

Recorded on 28 December 2026 on an Apple M5 Max (18 cores), Go 1.27.5, bundled scenarios, and the default configuration except where the harness sets it: trusted proxies on loopback, campaign alerts off, no minimum shadow period, a tarpit cap of 8 seconds per connection (below the harness client's 10-second timeout), an inspection budget of 20 ms (profile `inspection_budget`), and the profile's allowlisted actor types.

Why the budget is raised: when a request's inspection overruns `inspection.budget` (default 1 ms), Bindii fails open and skips the stages that are left, so that request is not scored. That is the right production behaviour, but on a shared CI runner, with every actor starting at the same instant, it made the first requests' outcomes depend on the runner. The `ci` run on GitHub once lost both canary replayers' decoy fetches this way. The report counts overruns (`inspection_budget_exceeded`); the recorded runs had none in about 720,000 requests, on a machine that was busy with other things. Inspection latency itself is measured by the stage benchmarks and the load test below.

| Profile | Mode | Actors (adversarial / benign) | Recall | Benign actor FP | Benign request FP | Median TTD |
| --- | --- | --- | --- | --- | --- | --- |
| `ci` (90s, speed 0.35) | shadow | 28 / 131 | 85.7% | 0% | 0% | 3.9 s (median 12 requests) |
| `enforce` (2m, speed 0.35) | enforce | 20 / 116 | 100% | 0% | 0% | 4.5 s (median 13 requests) |
| `mixed` (10m, full speed) | shadow | 70 / 433 | 85.7% | 0% | 0% | 10.0 s (median 12 requests) |
| `mixed` with `--mode enforce` | enforce | 70 / 433 | 85.7% | 0% | 0% | 10.0 s (median 12 requests) |

Per type (detected, median time to detect, median requests to detect):

| Type | `ci` | `mixed` |
| --- | --- | --- |
| `decoy_seeker` | 2 / 2, 0.0048 s, 1 | 5 / 5, 0.023 s, 1 |
| `canary_replayer` | 2 / 2, 0.0055 s, 1 | 5 / 5, 0.022 s, 1 |
| `schema_fuzzer` | 2 / 2, 1.7 s, 11 | 5 / 5, 5.0 s, 11 |
| `ipv6_hopper` | 2 / 2, 1.6 s, 13 | 5 / 5, 5.0 s, 13 |
| `encoding_rotation` | 2 / 2, 2.2 s, 6 | 5 / 5, 7.0 s, 6 |
| `credential_guesser` | 2 / 2, 3.2 s, 11 | 5 / 5, 9.8 s, 11 |
| `enumerator` | 2 / 2, 4.6 s, 44 | 5 / 5, 13 s, 44 |
| `adaptive` | 2 / 2, 5.7 s, 18.5 | 5 / 5, 17 s, 20 |
| `probe_mutate_retry` | 4 / 4, 6.5 s, 16 | 10 / 10, 19 s, 17 |
| `proxy_rotator` | 2 / 2, 7.3 s, 21 | 5 / 5, 17 s, 17 |
| `password_batcher` | 2 / 2, 8.4 s, 3 | 5 / 5, 24 s, 3 |
| `slow_low` | 0 / 2 | 0 / 5 |
| `machine_cadence` | 0 / 2 | 0 / 5 |

The `ci` profile gave the same recall (24 of 28) in each of the last three runs on this host, with a median time to detect of 3.9 s. GitHub's shared runners are slower and noisier; the one-actor tolerance absorbs a single timing-dependent loss.

Times to detect are longer in `mixed` because it runs at full speed (no pause multiplier), so the same number of requests takes longer. No benign actor of any type (browsers, visitors with phones, dashboards, mobile and partner API clients, replayed sessions, shared NAT, crawlers, service clients, file synchronisation, visitors of a page that is broken, people who mistype their password, offices and schools that sign in at once, branches of a company, people whose form is checked while they fill it in) was flagged in any profile. The figures are not comparable with those before 27 December 2026, because three types of attackers and five of visitors have been added since.

Canary replays from a fresh identity were recognised by a canary reuse record for 2 of 2 replayers in `ci`, and 5 of 5 in `mixed` in both modes. In enforce mode every replay was also stopped on arrival (`canary_replay_stopped` 5 of 5): the canary reuse is the only thing that links the replaying identity to the decoy fetch, so this shows Bindii's canary path working under enforcement. None of the 780 background population clients was flagged in any run.

Shadow and enforce compared on the same `mixed` actors: detection is identical (the same 60 of 70 actors, the same times to detect), because shadow mode computes the same actions it would enforce. Enforcement changes what attackers get: in enforce mode, with the harness's tarpit cap of 8 seconds per connection (the default `tarpit.max_duration` is 10 minutes, so held time in production would be far higher), they were held in the tarpit for a total of 20,739 seconds (about 5.8 hours of attacker time in a 10-minute run) and came back 16,839 times after being stopped. The run fails if the [automatic rollback](rollout.md#automatic-rollback) switches enforcement off, which attackers who come back that often must not achieve. No benign actor was challenged, blocked or tarpitted.

In the `enforce` run, with the same 8-second cap, agents were held in the tarpit for a total of 1,496 seconds (about 25 minutes of attacker time in a two-minute run) and came back 3,165 times after being challenged, blocked or tarpitted.

### Known gaps

The issue sets a target of at least 90% recall on the `mixed` profile, with false positives under 0.1% of benign requests. False positives meet the target. **Recall does not**: the `mixed` profile records 85.7%, and the two types below account for the whole shortfall. The baselines gate on the recorded numbers, not on the 90% target, so CI catches regressions without failing on a gap that is known and explained here.

- `machine_cadence`: regular, fast reads of a normal listing endpoint (one request every 150 ms with no errors and no probing) are not detected. The behavioural `machine_cadence` detector contributes 15 points, below the challenge threshold of 40 on its own. The `bindii/agentic-machine-cadence` scenario only fires above a sustained 5 requests per second and is log-only. This is deliberate: fast, well-behaved API clients look the same, and Bindii prefers missing a scraper that never probes over challenging real integrations. Operators who want to stop fast scrapers can raise the scenario's action, or add a rate rule for the endpoint.
- `slow_low`: one malformed write every eight seconds or so stays well under any rate and gives the scoring windows too little evidence. Its errors never reach the share or count that the error-feedback and probing detectors need inside their windows, and no scenario covers a single low-rate client. None were caught in the recorded runs. Longer windows would catch it at the cost of holding more state per client; operators can widen the probe-mutate-retry scenario's window for sensitive endpoints.

### What reaching 90% would cost

Catching either type would reach the target (65 of 70). On 25 December 2026 this was tried on the `mixed` profile with extra rules, and with legitimate clients added that resemble the two types: import jobs whose rows are all refused because of a bug, people who fill in a form wrongly two to four times, developers who try requests against an API by hand every 30 seconds, and catalogue syncs that page through a listing at machine speed.

| Extra rule (action `challenge`) | `slow_low` | `machine_cadence` | Legitimate clients flagged |
| --- | --- | --- | --- |
| 4 distinct refused JSON payloads in 10 minutes | 5 / 5 | 0 / 5 | 10 of 10 import jobs, 10 of 10 developers |
| 6, 8 or 10 distinct payloads, or 4 to 10 that differ from the one before | 0 / 5 | 0 / 5 | none |
| 20 refused JSON writes in 10 minutes | 5 / 5 | 0 / 5 | 10 of 10 import jobs. Replayed separately: every bulk import with 1% or 5% of its rows refused, and developers who try every 20 seconds |
| 30 or 40 refused JSON writes in 10 minutes | 0 / 5 | 0 / 5 | none |
| `agentic-machine-cadence` with an action | 0 / 5 | 5 / 5 | 5 of 5 catalogue syncs, and 5 of 5 shared networks of the standard profile |

The first rule reached 90.9% and flagged 0.43% of benign requests, against a limit of 0.1%. No rule tried separates these attackers from clients with an honest reason to do the same, so none is in the defaults. On a site that has no such clients, the first or third can be added as a custom scenario ([scenarios.md](scenarios.md)).

The same trial shows a limit of the recorded results. "No false positives" holds for the kinds of clients in the profile. The import jobs are not among them, and the bundled `agentic-probe-mutate-retry` flags all 10: a client whose every write is refused, each with a different payload, is what it looks for. Healthy imports with a few refused rows, the people and the developers were left alone by the bundled rules. Run in shadow mode first, and allowlist your own import jobs.

## Latency, throughput and memory

### Targets

- Added p99 latency under 2 ms at 5k rps on a typical 4 vCPU host.
- RSS within `state.max_memory_mb` plus a documented base overhead.

### Pipeline stage benchmarks

```sh
go test -run '^$' -bench . -benchtime 20000x -benchmem ./internal/proxy/ ./internal/decision/ ./internal/scenario/ ./internal/scoring/ ./internal/deception/ ./pkg/middleware/
```

| Benchmark | Stage | Time | Allocations |
| --- | --- | --- | --- |
| `BenchmarkIdentityResolve` | Identity (client IP, fingerprints, correlation key) | 1.3 us | 31 |
| `BenchmarkLookup100k` | Decision lookup, 100k decisions | 152 ns | 2 |
| `BenchmarkObserve` | Scoring state update | 700 ns | 6 |
| `BenchmarkScore` | Scoring read | 1.4 us | 22 |
| `BenchmarkDecoyMatch` | Decoy match | 158 ns | 5 |
| `BenchmarkEngine50Scenarios` | Scenario engine, 50 scenarios | 11 us per event (asynchronous, off the request path) | 21 |
| `BenchmarkEngineAllow` | Whole pipeline, allowed request | 275 ns | 7 |
| `BenchmarkProxyAllow` | Proxied request end to end | added p50 82 us, p99 237 us | 162 |

Garbage matters as well as time: the scenario engine runs off the request path, but the collector it triggers competes with requests for the same CPUs. Two rules keep it down, both covered by tests. The scenario engine converts each event for the expression VM once and shares it between scenarios (1.7 KB per event with 50 scenarios, not 43 KB), and the proxy recycles its 32 KB response copy buffers (14 KB per request in `BenchmarkProxyAllow`, which includes the test's own client and upstream, not 46 KB). At 5k rps with four CPUs this took the collector from 11 cycles a second to 2.

### Load test

`test/bench/loadtest.sh` starts a local upstream and Bindii. It then runs [oha](https://github.com/hatoo/oha) against both, either at fixed rates (`RATES="1000 5000 20000"`) or in a closed loop (`max`), and reports the added p50, p95 and p99.

```sh
go build -o bindii ./cmd/bindii
DURATION=10s CONCURRENCY=64 RATES="1000 5000 20000 max" ./test/bench/loadtest.sh
```

Recorded on the same host (load generator, upstream and Bindii share the machine), before the reduction in garbage described above:

| Rate | Added p50 | Added p95 | Added p99 |
| --- | --- | --- | --- |
| 1k rps | 0.14 ms | 0.17 ms | 0.20 ms |
| 5k rps | 0.25 ms | 0.39 ms | 0.80 ms |
| 20k rps | 0.43 ms | 0.71 ms | 1.06 ms |
| Closed loop (64 connections) | 1.12 ms | 1.73 ms | n/a |

The 2 ms gate in the nightly job is pessimistic: oha, the upstream and Bindii share the runner's four vCPUs, so part of the added tail is the load generator's. The gate also fails if the proxy does not achieve at least 95% of the 5k rps it is measured at, or if fewer than 99% of its responses succeed.

The closed-loop run reached 40.8k rps through Bindii, against 124k rps direct to the trivial upstream. The p99 difference is not meaningful there because the direct run's tail is dominated by the load generator. At 5k rps, the added p99 of 0.80 ms meets the 2 ms target with room for a slower host. Under sustained load the pipeline may log `inspection budget exceeded`: when a request's inspection runs past its budget, the remaining stages are skipped (fail open) rather than adding latency.

### Memory

| Test | Result |
| --- | --- |
| Scoring state store, 300k distinct clients x 3 paths, 64 MB budget (`TestStoreMemoryUnderHighCardinality`) | Heap +41 MB. 895k evictions kept the store at 5,952 windows, so eviction, not growth, absorbs cardinality |
| Feed with 1M indicators as decisions (`TestFeedScaleMemoryAndLookup`, `BINDII_MEMTEST_INDICATORS=1000000`) | Heap +545 MB (572 bytes per indicator), loaded in 0.76 s, 99 ns lookup |
| Tarpit at maximum connections (`TestTarpitAtMaxConnectionsMemoryAndLatency`) | 200 held connections, buffers within the 1 MB cap, ordinary requests unaffected |

The scoring state store is bounded by `state.max_memory_mb` (half of it goes to behavioural windows, half to the state of scenarios). The decision store is bounded separately by `decision_api.max_decisions` (200,000 by default, about 110 MB at the measured 557 to 572 bytes per decision). In a container or service with a memory limit, Bindii tells the garbage collector to work harder from 90% of it, unless `GOMEMLIMIT` is set. Plan RSS as `state.max_memory_mb` plus the decision store at that size, plus up to 45 MB for 100,000 canaries, plus a base overhead for the binary, scenarios, decoys and buffers. Idle RSS with the default configuration measured 48 MB; allow about 60 MB, and 100 MB for a site where tens of thousands of clients come within minutes. When every other request was a decoy hit from another IPv6 network, for 100 seconds, Bindii took up 743 MB at most with a limit of 768 MB, and 632 MB with one of 512 MB, where the system would have ended it. A deployment loading a 1M-indicator feed must raise `decision_api.max_decisions` and plan about 550 MB for it.

### Soak

The nightly soak job runs the mixed profile for three hours with `--sample-every 60s --leak-check`. Two checks fail it:

- Goroutines: idle goroutines after the run exceed those before it by more than 64.
- Heap: the live heap keeps growing. Each in-run sample is taken just after a collection, so it reads the live set. The lowest reading in the last quarter of the run is compared with the lowest in the second quarter, once state stores have had a quarter of the run to fill to their caps. Growth beyond 25% plus 32 MB fails. The trend needs at least 20 in-run samples (five per quarter), so the 90-second `ci` run at the default 10-second interval is never judged on it.

The harness shares a process with the in-process Bindii, so these are process figures. The harness's own request and decision records are streamed to disk, the background population's requests are discarded, and its population and connections are fixed in size, so growth is Bindii's. The soak job compresses `requests.jsonl` and `decisions.log` before upload; `recompute` reads the `.gz` files. The goroutine and heap samples are published in the job summary and in `resources.json`.

In the 90-second `ci` run, idle goroutines went from 142 before the run to 58 after it, and idle heap from 101 to 97 MB. (The heap trend needs 20 in-run samples, so it is not computed for runs this short at the default 10 s interval.)

In the 10-minute `mixed` run (355 actors plus the 780-client background population), goroutines held steady at about 3,840 under load (client and server sides of every connection) and fell to 70 idle afterwards (142 before). Each in-run sample follows a collection, so it reads the live heap: its floor was 125.2 MB in the second quarter of the run and 125.6 MB in the last, so nothing accumulated. The enforce-mode run of the same actors was the same (125.1 MB and 125.4 MB). An earlier version of the harness kept every request in memory, which made the process's reserved memory climb steadily and hid Bindii's own behaviour; requests are now streamed to disk.

The heap trend has only been exercised over 10-minute runs so far; read the first nightly soak results before treating the three-hour behaviour as established.

## Deviations from the issue's design

- **TLS and JA4.** This is a real gap in what the harness exercises. The issue asks for browser actors with common browser JA4 fingerprints through uTLS profiles. The harness speaks plain HTTP to Bindii on loopback, so actors have no TLS or JA4 fingerprint. Browser and agent fingerprints are carried by the user agent, `Accept-Language` and header order, which feed the same correlation key. JA4 rarity and JA4-based correlation are covered by the identity package's own tests, not by the harness, so the harness does not test, for example, a rotator that keeps one JA4 while changing its user agent, or browsers that share a JA4. uTLS browser profiles would add a dependency and a TLS listener for a signal the harness can already vary.
- **Source addresses.** Actors present their source address in `X-Forwarded-For`, and the in-process Bindii trusts loopback as a proxy, instead of binding to many loopback aliases or network namespaces. This runs unprivileged on any host, including macOS where only `127.0.0.1` exists by default, and exercises the same per-IP state, but through Bindii's trusted-proxy path rather than its peer-address path.
- **Fixtures.** `test/harness/fixtures/sessions.jsonl` holds hand-written sanitised sessions shaped on ordinary storefront traffic, not captured traffic, so nothing personal can leak into the repository.
- **Benchmarks over time.** Nightly reports are kept as workflow artefacts for 90 days. They are not yet compared automatically (for example with `benchstat`) against a stored history; the harness baselines and the 2 ms latency gate are the automated regression checks.
