# Observability: metrics, tracing, SIEM decision logs and alerting

```yaml
observability:
  metrics:
    enabled: true
    listen: ""                     # extra /metrics listener ("" = admin listener only)
    bearer_token_file: ""          # required when listen is not loopback
  tracing:
    enabled: false
    exporter: otlp                 # otlp (gRPC, 4317) | otlphttp (4318)
    endpoint: "127.0.0.1:4317"
    insecure: false                # plain text, loopback endpoints only
    ca_file: ""                    # extra CA for a collector with a private certificate
    sample_ratio: 0.01             # requests with a decision are always kept
    propagate_upstream: false      # send W3C traceparent to the upstream
  decisions_log:
    enabled: false
    format: json                   # json | ecs | cef
    file: stderr                   # or a path; reopened on SIGHUP
    max_size_mb: 0                 # begin a new file at this size (0: never)
    max_files: 10                  # full files to keep, as file.1, file.2 and so on
    buffer: 10000                  # records queued; overflow is dropped and counted
    syslog:
      enabled: false
      network: tcp                 # tcp | udp
      address: "127.0.0.1:514"
      tls: false
      ca_file: ""
  alerts:
    allowed_hosts: []              # webhook hosts ("hooks.slack.com", "*.webhook.office.com")
    private_hosts: []              # on-premises receivers allowed to resolve to private addresses
    repeat_interval: 15m
    webhooks:
      - name: soc-teams
        url_file: /etc/bindii/secrets/teams-webhook   # mode 0600; or url: "https://..."
        format: teams              # generic | slack | teams
        min_severity: medium       # low | medium | high | critical
    rules:
      campaign_detected:
        enabled: true
        window: 10m
        min_distinct_clients: 20
        min_decisions: 50
      rollback_triggered: true
      feed_update_failed_for: 6h
      bouncer_missing_for: 5m
      circuit_breaker_open: true
privacy:
  hash_client_ip: false            # hash client addresses in logs, traces and alerts
```

The following settings apply on a hot reload:
- the decision log format
- alerts (webhooks, rules, repeat interval)
- the tracing sample ratio and propagation
- privacy

Turning features on or off, file paths and endpoints need a restart.

## Prometheus metrics

`/metrics` is served on the admin listener. If that is not on loopback and `bearer_token_file` is set, it requires that token or the admin token there; without one, whoever can reach the listener can read the metrics, and `bindii config validate` warns about it. It is also served on `observability.metrics.listen` if that is set, and that listener requires a bearer token whenever it is not on loopback. The dedicated listener speaks plain HTTP, so when it is not on loopback, put it behind a TLS-terminating proxy or reach it over a private network, so the token does not cross an untrusted network in clear text.

| Metric | Type | Labels |
| --- | --- | --- |
| `bindii_requests_total` | counter | `route`, `method`, `status_class` (`2xx` and so on; `other` when the client went away before there was a response) |
| `bindii_request_duration_seconds` | histogram | `route`. Up to the end of the response, or until the client has not read on for a second |
| `bindii_inspection_duration_seconds` | histogram | `stage` |
| `bindii_inspection_budget_exceeded_total` | counter | |
| `bindii_circuit_open` | gauge | |
| `bindii_open_connections` | gauge | |
| `bindii_connections_closed_total` | counter | |
| `bindii_unread_responses_ended_total` | counter | |
| `bindii_decisions_total` | counter | `action`, `origin`, `scenario`, `shadow` |
| `bindii_active_decisions` | gauge | `scope`, `action` |
| `bindii_decision_database_up` | gauge | |
| `bindii_decision_write_failures_total` | counter | |
| `bindii_actions_total` | counter | `intended`, `applied`, `outcome` |
| `bindii_score_histogram` | histogram | |
| `bindii_scenario_matches_total` | counter | `scenario` |
| `bindii_scenario_budget_exceeded_total` | counter | |
| `bindii_decoy_hits_total` | counter | `decoy` |
| `bindii_tarpit_active_connections` | gauge | |
| `bindii_tarpit_seconds_total` | counter | |
| `bindii_canary_reuse_total` | counter | |
| `bindii_events_dropped_total` | counter | `engine` (`scoring`, `scenario`) |
| `bindii_state_entries` | gauge | `key_kind` |
| `bindii_state_evictions_total` | counter | |
| `bindii_feed_version_info` | gauge | `source`, `version` |
| `bindii_feed_updates_total` | counter | `source`, `result` |
| `bindii_rollback_active` | gauge | |
| `bindii_rollout_mode` | gauge | `mode` |
| `bindii_bouncer_last_seen_seconds` | gauge | `bouncer` |
| `bindii_decision_log_dropped_total` | counter | `sink` (`file`, `syslog`) |
| `bindii_decision_log_write_errors_total` | counter | |
| `bindii_trace_spans_shed_total` | counter | |
| `bindii_campaign_observations_dropped_total` | counter | |
| `bindii_alerts_sent_total`, `bindii_alerts_failed_total` | counter | |
| `bindii_build_info` | gauge | `version`, `commit`, `go_version` |

Cardinality is bounded:
- No metric is labelled by client address, path, user agent, correlation key or JA4.
- `route` is the configured route template (`host` + `path_prefix`), the same for proxied, blocked and decoy requests.
- `method` is limited to the standard methods, with everything else counted as `OTHER`.
- Label values come from configuration or bounded sets (scenario names, decoy paths, feed sources, bouncer names).
- Every metric family is capped at 1,000 series. Beyond that, new values are counted under `other`.

## OpenTelemetry tracing

Each request gets a server span (`bindii GET <route>`, or `bindii HTTP <route>` for a method that HTTP itself does not define, which is then in `http.request.method_original`) with a child span for every pipeline stage (`stage identity`, `stage scoring`, `stage scenario`, and so on). Spans are exported over OTLP, using gRPC by default or HTTP with `exporter: otlphttp`. TLS is used unless `insecure: true` is set, which is only allowed for a loopback collector.

Sampling is decision-aware:
- Every request is recorded.
- A trace is exported if it was head-sampled, or if the request produced a decision (an enforcing action or a decoy). Decision traces are therefore always kept, even at a 1% sample ratio.
- A trace is head-sampled if it arrived from one of `server.trusted_proxies` with the W3C sampled flag set. Otherwise it is sampled at `sample_ratio`, deciding on Bindii's own random span id when the client supplied the trace id. A client's own sampled flag and its choice of trace id are both ignored, because any client could otherwise force all of its requests to be exported.
- Child spans of a request are buffered until its own span ends, also when other requests share its trace, bounded at 10,000 requests of up to 64 spans each. They are dropped after 70 minutes if the request never ends. That is longer than a tarpit can hold a connection, so slow decisions keep their stage spans.

An incoming W3C `traceparent` is continued and passed on to the upstream with Bindii's own span id, so the application's spans join the trace. With `propagate_upstream: true`, Bindii also starts a `traceparent` for requests that arrive without one. The sampled flag sent upstream is Bindii's head decision, not "sampled" for every request, so an upstream that follows its parent samples at the same rate. Decision traces kept only because of their decision may therefore lack the upstream's spans.

Decision log records carry the `trace.id`, so a SIEM alert links to its trace.

## Process log

What Bindii itself has to say goes to stderr, or to `logging.file`: starts and reloads, warnings, and in shadow mode too, the score of a request and what would have been done. `logging.level` can be changed without a restart.

Many lines are about one request or connection, so each kind of line is written at most 50 times per second. The rest are counted in a line `log lines suppressed` with `line` (the text of the last one) and `count`, which comes with the next line of any kind. A scan therefore cannot make the system's journal drop lines that matter, and fills a disk with them slowly at worst: one kind of line can still make up a gigabyte in a day. Set `logging.max_size_mb` if you write to a file. With `logging.level: debug` every line is written.

Metrics count every request, and the decision log below has every detection.

## SIEM decision logs

With `decisions_log.enabled`, every detection and every decision is written to a separate stream, one record per line:
- A detection is a request with an enforcing intended action or a decoy hit.
- A decision is one created in the decision store.

Writing is asynchronous: requests only enqueue a record. When the buffer is full, records are dropped and counted (`bindii_decision_log_dropped_total`), so a slow disk or collector never slows traffic. The file and syslog have separate queues, so a slow syslog collector does not hold up the file.

**Limit the size of a file.** Every request that is held writes a record of up to a few kilobytes, so somebody who goes on after a block decides how fast the file grows. When the disk is full, new decisions are not saved either. With `max_size_mb: 100`, Bindii begins a new file at 100 MB and keeps `max_files` full ones besides, so ten make at most 1.1 GB. `logging.file` has the same two settings. Neither has a limit unless you set one, because the oldest records are deleted then: ship them elsewhere first if you have to keep them.

A daily `logrotate` works as well, but can come too late. Afterwards, send `SIGHUP` (`systemctl reload bindii`) and the file is reopened. A failed reopen is logged and counted in `bindii_decision_log_write_errors_total`, and records go on into the old file.

Decision records come from the decision store and cover every decision, whoever made it: scenarios, scoring, decoys, feeds, and the Decision and Admin APIs. Matches of `action: log` scenarios create no decision, so they are written as detection records (`outcome: scenario_match`), with the client's address, ASN, JA4 and path.

Every value that an attacker can influence is sanitised before it is written. This covers paths, user agents, scenario names, reasons and fingerprints. Control characters, including newlines and terminal escapes, become `\uXXXX`, invalid UTF-8 is replaced, and fields are length-limited. In CEF, `|` in the header and `=` and `\` in extensions are escaped.

With `privacy.hash_client_ip: true`, client addresses are replaced with a keyed hash (`iph_` and 16 hex characters). The hash is stable per deployment, so it can still be correlated, but it cannot be reversed. This applies to the decision log (client addresses and IP and CIDR decision values), traces and alerts. It does not cover Bindii's own operational process log (`logging`), the local Admin API and dashboard, or the decision store and bouncers, which need real addresses to enforce. The process log is for operators of the host. If it is shipped to the same place as the decision log, set `logging.level: warn`, which omits the per-match informational lines that carry client addresses.

### Formats

**json**: Bindii's own flat fields (`time`, `kind`, `action`, `outcome`, `shadow`, `scenario`, `client_ip`, `asn`, `ja4`, `path`, `score`, `reasons` and so on).

**ecs**: Elastic Common Schema 8.11:
- `@timestamp`
- `event.type` (`denied` only when the action was enforced; `info` for shadow and log-only detections; `creation` for decisions)
- `event.kind` (`alert` for detections, `event` for decisions), `event.category: [intrusion_detection]`, `event.action`, `event.outcome`, `event.dataset` (`bindii.detection` or `bindii.decision`)
- `source.ip` (`source.address` when hashed), `source.as.number`, `source.geo.country_iso_code`
- `http.request.method`, `url.path` (normalised), `http.response.status_code`, `user_agent.original` (truncated)
- `rule.name`, `trace.id`
- `bindii.ja4`, `bindii.h2_fingerprint`, `bindii.correlation_key`, `bindii.score`, `bindii.reasons`, `bindii.scenario`, `bindii.decision.{action,shadow,outcome,duration,scope,value,origin}`

**cef**: ArcSight Common Event Format:

```
CEF:0|jusso-dev|Bindii|0.3.0|bindii/agentic-probe-mutate-retry|bindii/agentic-probe-mutate-retry|6|rt=1766286000000 act=tarpit src=203.0.113.7 requestMethod=POST request=/api/{id} outcome=enforced cs1Label=scenario cs1=bindii/agentic-probe-mutate-retry cs2Label=ja4 cs2=t13d... cn1Label=score cn1=87 cn2Label=asn cn2=64500 flexString1Label=shadow flexString1=false
```

Severity is 8 for block, 6 for tarpit and decoy, 5 for challenge and 3 for log. When client addresses are hashed, the hash goes in `flexString2` (`client_hash`) rather than `src`, which must hold an address.

### Syslog

With `syslog.enabled`, the same formatted records are also sent to a syslog collector:
- RFC 5424 format, facility local0, severity informational, app name `bindii`, message id `decision`.
- TCP uses octet-counted framing, with optional TLS (verified, with an optional `ca_file`). UDP sends one datagram per record.
- If the collector is down, records are dropped and the connection is retried with backoff (up to a minute), and requests are never affected.

## Ingesting into a SIEM

### Microsoft Sentinel / Log Analytics

Send ECS JSON to a custom table through the Azure Monitor Agent, using a data collection rule with a custom JSON log, or send CEF through the AMA CEF connector over syslog.

With a custom table `BindiiDecisions_CL` (the ECS fields flattened):

```kusto
// Active campaigns: many clients tripping agentic scenarios
BindiiDecisions_CL
| where TimeGenerated > ago(1h) and event_kind_s == "alert"
| summarize clients = dcount(source_ip_s), hits = count() by bindii_scenario_s, bin(TimeGenerated, 10m)
| where clients > 20
| order by TimeGenerated desc

// Top attacking networks
BindiiDecisions_CL
| where TimeGenerated > ago(24h) and event_kind_s == "alert"
| summarize hits = count(), clients = dcount(source_ip_s) by source_as_number_d
| top 20 by hits
```

With CEF through AMA, the records land in `CommonSecurityLog`:

```kusto
CommonSecurityLog
| where DeviceVendor == "jusso-dev" and DeviceProduct == "Bindii"
| summarize count() by Activity, DeviceAction, SourceIP
```

### Splunk

Monitor the file, or receive the syslog stream, with `sourcetype=bindii:ecs` (JSON, `KV_MODE = json`, `TIME_PREFIX = "@timestamp":"`) or `sourcetype=cef`.

```spl
index=security sourcetype=bindii:ecs event.kind=alert
| stats dc(source.ip) AS clients count AS hits BY bindii.scenario
| where clients > 20
| sort - hits

index=security sourcetype=bindii:ecs bindii.decision.shadow=false
| timechart span=5m count BY event.action
```

### Grafana Loki

Ship the file with Promtail or Alloy. Use low-cardinality labels only (`job="bindii"`, `kind`, `action`) and leave addresses and paths in the log line.

```logql
sum by (action) (count_over_time({job="bindii"} | json | event_kind="alert" [5m]))

topk(10, sum by (source_as_number) (count_over_time({job="bindii"} | json | event_kind="alert" [1h])))

{job="bindii"} | json | bindii_scenario=~"bindii/agentic.*" | line_format "{{.source_ip}} {{.url_path}}"
```

### Elastic

ECS records map directly. Use a Filebeat `filestream` input with the `ndjson` parser (`target: ""`, `add_error_key: true`) into a `logs-bindii.decisions-*` data stream. `source.ip` is a valid `ip` field. When addresses are hashed it is omitted and `source.address` is used instead, which is a keyword. Detection rules can key on `event.kind: alert` and `rule.name`.

## Alerting

Alerts are delivered to webhooks:

| Rule | Fires when | Severity |
| --- | --- | --- |
| `campaign_detected` | at least `min_distinct_clients` distinct clients trigger agentic scenarios (labelled `category: agentic-attack`) at least `min_decisions` times within `window`. Every agentic scenario match in this process counts, including repeat matches by the same client and log-only scenarios. Agentic decisions that arrive from elsewhere (feeds, bouncer and API clients, collaboration) count once each. A decision created by a match is not counted again. A client is a source address, so a scenario scoped by correlation key still counts each rotating address. | high |
| `rollback_triggered` | automatic rollback forces shadow mode | critical |
| `feed_update_failed` | a feed source has failed to update for `feed_update_failed_for` | medium |
| `bouncer_missing` | a bouncer that has connected is out of contact for `bouncer_missing_for`: it has no stream open and makes no request. The time that Bindii itself was down does not count, and less than a minute and two `stream_keepalive` (90 seconds by default) is not possible | high |
| `decision_database_unavailable` | Bindii started without its decision database, which it could not open ([operator-guide.md](operator-guide.md), Damaged state), or decisions cannot be saved at the moment. Always on | critical, or high if they are only not saved |
| `circuit_breaker_open` | the inspection circuit breaker opens, including when it opened and closed again between two evaluations. Requests pass uninspected then, or get a 503 with `inspection.fail_mode: closed` | high, or critical with `fail_mode: closed` |

A campaign alert summarises the top scenarios, ASNs and JA4 fingerprints, and the decoys the campaign's clients requested. Decoy hits appear in the summary but do not count towards the thresholds. Window membership uses the time Bindii saw each decision, so a backdated decision cannot hide or stretch the window. Rules are evaluated every 15 seconds. The campaign detector keeps a fixed-size ring of the most recent 100,000 observations, filled off the request path, so its memory and cost do not grow with the attack.

Delivery rules:
- **Deduplication.** An alert notifies once when it starts firing, then at most once per `repeat_interval` while it keeps firing. A `resolved` notification is sent when the condition clears. Each webhook receives only alerts at or above its `min_severity`.
- **Retries.** Delivery is asynchronous, with a queue and worker per webhook, so a slow or dead endpoint never delays the others. Each delivery gets up to three attempts with exponential backoff. Client errors other than 429 are not retried.
- **Payloads.** `generic` (below), `slack` (`{"text": ...}`, with `<`, `>` and `&` escaped so attacker text cannot mention users or add links) and `teams` (an Adaptive Card message, with markdown escaped so attacker text cannot add links or formatting).
- **Several instances.** `instance` is the host name of the Bindii that sends the alert (in Kubernetes, the pod's name).
- **Turning rules off.** If a rule is turned off by a reload, or a feed source or bouncer is removed, any alert it has firing is resolved.

```json
{
  "rule": "campaign_detected",
  "severity": "high",
  "status": "firing",
  "started_at": "2026-12-21T03:00:00Z",
  "summary": "74 clients triggered agentic scenarios 312 times in 10m0s",
  "instance": "edge-1",
  "mode": "shadow",
  "top_scenarios": ["bindii/agentic-probe-mutate-retry"],
  "top_asns": [64500],
  "top_ja4s": ["t13d1516h2_8daaf6152771_e5627efa2ab1"],
  "top_decoys": ["/.env"]
}
```

### Webhook safety

- Webhook URLs often embed a secret. Keep them in `url_file`, which Bindii refuses to read if others can read it. URLs never appear in logs or errors, only the webhook's name.
- Destinations must use HTTPS. `allowed_hosts` restricts them to known hosts.
- Even without that restriction, Bindii only connects to public addresses. The exception is hosts listed in `private_hosts`, which are on-premises SOAR or SIEM receivers that are expected to resolve to private addresses. Private, loopback, link-local and shared ranges are refused, as are NAT64 and 6to4 addresses that can embed them. The check runs on the resolved address at connect time, so DNS rebinding to an internal address fails.
- Redirects are never followed, and every request has a timeout.
