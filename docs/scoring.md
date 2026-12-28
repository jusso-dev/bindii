# Behavioural scoring

Signature WAFs inspect one request at a time. Bindii scores how a client behaves **across** requests, tracked under several identities at once, so an agent that probes, mutates and retries builds up a score even when every single request looks harmless.

## Pipeline

1. The scoring stage builds an `Event` for the request (normalised path, query keys, payload signature, encoding indicators, hashed session key) and scores it against the stored state of each of its keys. The result is attached to `RequestContext.Annotations["scoring"]` and mapped to an action through the thresholds. The rollout mode decides whether that action is enforced; in shadow mode it is logged with `shadow: true`.
2. When the response is complete, or its client has not read on for a second, an observer adds the status and size and enqueues the event. A single worker folds events into the state store **off the request path**, in arrival order, so per-key sequences (retries, id walks, gaps) are preserved. A late event (concurrent responses complete in any order) never moves a window's clock backwards. When the queue is full, events are dropped and counted (`Stats().Dropped`), so overload degrades to less scoring, never to added latency.

Because recording is asynchronous, a request is scored against behaviour up to the previous request, plus its own direct signals such as decoy hits.

Events are timestamped when the request arrives. They are recorded when the response completes, or a second after its client has stopped reading: over HTTP/2, a client knows the status without taking anything else, and could try out as much as it liked otherwise. The size is what was sent by then, and of a body without a length only the part that had arrived counts. What a client sends later, after the application has begun to answer, is not inspected. Overlapping requests can complete out of order. A late event is folded into the right one-second and one-minute buckets and distinct-set generation without rewinding the window, and sequence detectors (retries, id walks) compare it with the request that was recorded immediately before it.

## Event

| Field | Notes |
| --- | --- |
| `Path` | Normalised: percent-encoding is decoded once, path parameters (`;...`) are dropped, empty and dot segments are resolved, and numeric segments become `{int}`, UUIDs `{uuid}`, hex of 16+ characters `{hex}`, long base64-like tokens `{b64}`, also in the digest of a container image (`sha256:{hex}`) and in file names (`{b64}.narinfo`), and the name of a package `{package}` where pip, Composer, Go, Maven, Gradle or NuGet ask a repository for it (`/simple/{package}/`, `/github.com/{package}`). Directories of one or two hex digits in front of a digest belong to it, as in a git repository (`/objects/3f/2b9c...` is `/objects/{hex}/{hex}`). `/users/123` and `/users/456` both map to `/users/{int}`. Truncated to 512 bytes and 32 segments |
| `RawPath` | Truncated to 512 bytes |
| `QueryKeys` | Sorted, de-duplicated names, at most 32 |
| `PayloadSig` | 64-bit simhash of the normalised path, query tokens and body prefix. A body in UTF-16 or UTF-32, or in the character set of a mainframe that its content type names (`charset=ibm037`), is read as the text it is, as many JSON and XML readers do. What the body looks like decides, because many others do not care about the name. A form with names of fields in such a character set, which no browser sends, counts as a password as a whole. Ids, numbers, dates and times do not count, nor does the value that directly follows a name that only numbers requests (`requestId=a1`, `"traceId":"a1"`, also `nonce` and `callback`), if it is a plain word. The content of files does not count either. A Hamming distance of 4 or more is a different payload |
| `PayloadHash` | Exact hash of the same inputs, with a seed that is new at every start, used for distinct counting. Case and what is between the tokens count as well, and small numbers do if the text has characters that mean something to a database, a shell or a browser (`ORDER BY 7--`). What comes after the first 256 tokens or 4 KiB of the body counts as it is. Two payloads with another hash that are close by their simhash are *similar*: the next event for a webhook, a long text that is saved again. An attacker can surround what is tried out with as much that stays the same, so similar payloads count, but a tenth. Another number in a value with a function, a quote or a comment (`1' and ascii(substring(pw,1,1))>96`) makes a different payload: that is how a password is read out of a database letter by letter, with the same words each time. Only if the application has rejected most of the latest requests there (70%) is it similar, and for the score even the same, because then the answers tell nothing: a page that asks for one order after another in GraphQL (`order(id: 7)`) does the same while the application is down. Header fields and cookies (the first 8 KB) are part of it if they have the end of a string in a query, a function call or a template (`id=1' and sleep(5)`, `${jndi:...}`), and are left out otherwise, because cookies are new all the time. So are `Authorization`, `Referer`, `Baggage`, `If-Match`, `Sec-...` and fields with the name of a file. The content of a file (a part of a form with a `filename` that is not empty, if the form is as regular as browsers write it, or a body with the type of a picture, a film or an archive that does not begin like JSON, XML or a form) counts in `PayloadHash` alone |
| Guesses | If the answer is 400, 401, 402, 403 or 422, the user name together with the password, code or card number also decide: another combination is a different payload, whatever else the request has. Every digit counts in the values of such fields (`password`, `pin`, `userPin`, `otp`, `cardNumber`, `cvv`; names ending in `code`, and tokens that somebody gets by message, only at paths where people sign in, verify, confirm, unlock or activate something), if they have at least four characters (three for `cvv`) and a code no more than twenty, unless it is all digits (a token is longer; nobody can guess it, and everybody in an office has another one that expires; only letters and digits count, and of a number with words after it only the number), and in a code at the end of a path (`/unlock/4711`). Names of tokens that a page has, such as `csrf_token`, do not count. Many applications refuse a password without an error. So a form that is sent, or a password sent to a path to sign in, in the body or in the address and with any method, is a rejection as well if two things come together: the answer looks like one (200 with a page, as the form again, or a redirect to the same path, to a page to sign in, to where the request says it came from, or to an address with a word like `error`), and the same client has just tried another password for the same user. When a class signs in, the user is another one each time, also if all have the same password to begin with. Data as the answer (JSON) says nothing, whatever is in it, nor does a redirect to another page. The scenario `credential-retry` logs the same request with sixty passwords. The user is that of the fields named for one (`log`, `user[login]`, `emailAddress`) where the password is, or, if there is none, that of an account or a number (`account`, `phone`, `id`, but not `form_id`). A form may have fields that are the same for everybody and look like one, such as the button `login=Sign+In`, and an attacker can add some that are new each time. So if some of them are the same and others are not, it weighs a tenth. A password that is typed further, or deleted letter by letter, is the same guess until it is typed further again, and a similar payload if a form that is checked at each key answers 400 or 422. That is so only as long as nothing else in the request changes. Codes and PINs do not count there, because they are new each time: at the second step to sign in, at a terminal, for a ticket. The same password for one user after another counts for `credential-guessing` alone, and only if the answer to the form is a page with 200 |
| `SessionKey` | HMAC of the configured session cookie (or the `Authorization` header) with a daily salt derived from the deployment secret. Raw tokens are never stored, and keys from different days cannot be linked |
| `Encoding` | Indicators: percent encoding, double encoding, unicode escapes, case toggling, comment insertion, traversal encodings, null bytes, HTML entities, base64 blobs |

## State store

- 64 shards, each with its own mutex and an LRU list, keyed by `(kind, value)`.
- Per key: 60 one-second buckets and 30 one-minute buckets (requests, errors, 404s, rejected requests, decoy hits); distinct counts of paths, payloads, query keys, IPs, sessions, user agents and 404 paths; the last 64 inter-arrival gaps; the last 16 requests; and decaying counters for changed requests to an endpoint after a rejection and after any other answer, encoding shifts and sequential id steps.
- Distinct counts are exact up to 32 items, then switch to a fixed 512-bit linear counting sketch, so memory per key is bounded. Counts cover the current and previous minute.
- Capacity is the smaller of `scoring.max_entries` and half of `state.max_memory_mb` divided by a conservative 11 KiB per key (the measured worst case is about 10 KB, with every distinct set just below the sketch switch, plus a share of the established-session set). Least recently used keys are evicted at the cap, and keys idle for 30 minutes are swept every minute.
- Window arithmetic uses a monotonic clock (the engine's start time plus monotonic elapsed time), so wall clock steps cannot corrupt buckets or decay.
- All key values are bounded strings (IP, prefix, fixed-length hashes), and attacker-controlled paths and query keys only enter as hashes in bounded sets.

## Keys

`scoring.keys` selects the identities tracked, from `ip`, `ja4`, `correlation`, `session`, `prefix` and `asn`. The default is `[ip, correlation, session, prefix]`. For `ip`, all addresses of one public IPv6 /64 are one client, because every host has that many and may use another each time.

Keys fall into two groups:

- **Actor keys** describe one client: a session, a correlation key that is neither `common` nor used by several established sessions, and an IP that is not shared.
- **Aggregate keys** mix many clients: a `/24` prefix, an ASN, a JA4, a crowd correlation key (`common`, or used by at least `shared_ip.min_sessions` established sessions, such as a managed fleet behind one egress), and a shared IP.

The score is a corroborated combination, not a maximum across keys:

1. The highest actor-key score is the base.
2. Aggregate keys never set the score on their own. When an actor key already scores, the strongest aggregate key adds a quarter of its score to the actor score as context, if at least two hosts with that key had something rejected or hit a decoy in the last minute. A client alone in its network does not corroborate itself.
3. A shared IP's score counts only up to `shared_ip.ip_only_cap` unless an actor key corroborates it. One attacker in a `/24`, a CGNAT range or a popular fingerprint therefore cannot raise the score of every other client in it (`TestFuzzerDoesNotTarItsPrefix`).
4. A decoy hit on the current request adds `decoy_hit` in full. Decoy history is only counted on actor keys.
5. `cross_ip` (below) adds part of a correlation key's score across IPs.

## Detectors

Each detector is a pure function of the key's summary and the current event, returning 0 to 1. Its weight converts that to points; the score is capped at 100.

| Detector | Weight | Signal |
| --- | --- | --- |
| `probe_mutate_retry` | 25 | A rejected request followed within 10 s by a request to the same endpoint with a different payload, counted over a decaying one-minute window. One that comes before the last that counted in full was answered, and within a second of it, weighs a tenth: a page sends many together, before it has any answer. So does a similar payload. A payload sent again within a minute or two does not count, as when a page refreshes, unless the client has just tried several new ones there one after another. It scores in full if at least 40% of the changed requests to an endpoint follow a rejection, and nothing up to 10%: an application that sends everything to one endpoint has another request after every error |
| `payload_mutation` | 20 | Many distinct payloads per endpoint relative to request count, combined with volume. It scores in full if the application rejects a fifth of the requests or more, and a fifth of that if it accepts them all, as when someone saves, records or uploads things |
| `error_feedback` | 20 | A high share of rejected requests combined with changes in encoding, method or content type after rejected requests for the same resource. A changed method or content type counts only if it is rejected too, since many clients look whether a file is there before they create it |
| `enumeration` | 20 | Many distinct normalised paths or query keys, sequential id walks (`/orders/1000`, `/orders/1001`, ...) and bursts of distinct 404s. Scripts, pictures and other assets that are there (2xx, 304) do not count, because a large application loads hundreds of them. If the answer is HTML, XML, CSV or JSON, it is no asset, whatever its name ends with. The more of its requests create something (201, or an accepted `PUT`), the less it counts, down to nothing from a quarter on: whoever copies files asks for many names |
| `machine_cadence` | 15 | Median inter-arrival under 150 ms with low variation, or a sustained high rate, apart from scripts, pictures and other assets that are there; for browser-like clients, many page loads with no asset requests |
| `decoy_hit` | 60 | Requests to decoy routes |
| `cross_ip` | 0.5 (share) | A correlation key seen from several IPs lends half of its own score, scaled by how many IPs, to each request using it, unless the key is `common` |

A request counts as rejected if the application turned it down for what it asked: with a 4xx or 5xx, but not with a 401 (unless the request carried a password, or its path is one where people sign in), 408, 429, or 502 and above, and not if Bindii answered. Forms that somebody is still filling in are not either (`evt.PayloadSimilar` in [scenarios.md](scenarios.md#expressions)). Nor does a 500 count if the request is not to blame for it: if the same one (whatever numbers and ids are in it) worked before, for anyone who sent the same attack in a header field or cookie or none, or has ended in a server error for two other hosts within ten minutes. Numbers in a value that may tell a database or a shell to calculate something have to be the same as well, unless such requests have failed five times in a row, whatever the numbers. That is what pages send when the application behind them breaks. What an attacker tries out is new each time, so its errors count, from any number of addresses. Nor does a 404 count for a page that was there: if the application has served exactly the same address (query included) to the same host lately, or if the whole site is away. Many servers answer everything with 404 while an application is replaced. That is taken for true if five pages that several hosts had, three at least, are missing for three hosts, one of them for a host that had it, and nothing but assets has worked since on the whole route, whatever the name, for at most ten minutes. Each host is then forgiven 15 pages in ten minutes that it did not have on the route, because somebody with several addresses may bring this about where nobody else is. Otherwise a page that others have counts as well, as it may be hidden from this client. With basic authentication a 401 judges the user name and password alone (except where people sign in), so a machine that goes on with an expired password, whatever data it sends, tries nothing out. A page whose session has expired, or that asks for its data during an outage or while it is challenged, has nothing to learn from the answers. Scenarios see the same as `evt.Rejected`.

Requests that Bindii answered itself are left out of the shares above: they are neither rejected nor accepted. Otherwise whoever is held would look harmless after a few of Bindii's own answers, and get some requests through. They add nothing either, so a visitor who loads the page again while it is challenged does not end up blocked for that. A client that is held for its score is let go when what counted against it is a minute or two old.

A single behaviour saturates at its own weight. Reaching the default challenge threshold (40) takes either a decoy hit or a combination of behaviours, such as a fuzzing loop (retry, mutation and error feedback together). Single-pattern detections are the job of declarative scenarios ([scenarios.md](scenarios.md)).

### Aggregate keys

`enumeration` and `machine_cadence` describe one client's behaviour. On keys that mix many clients (a `/24` prefix, an ASN, a JA4, a `common` correlation key, a correlation key used by several sessions, or a shared IP), interleaved requests from many people look like a crowd moving fast across many paths, so those two detectors are skipped. The payload-centred detectors still apply, which is how a fuzzing loop spread over a `/24` is still caught.

### Shared NAT safeguard

An IP that carries at least `shared_ip.min_sessions` distinct **established** sessions, or `min_user_agents` distinct user agents seen with established sessions, in the short window is treated as shared (CGNAT, corporate egress, universities). Its score is capped at `shared_ip.ip_only_cap` unless an actor key (a session or non-common correlation key) corroborates it, and its crowd detectors are skipped. The default cap is 79, just below the block threshold: a mixed-user IP can be challenged or tarpitted on IP-level evidence, but never blocked without corroboration. (At default weights a shared IP's own score tops out at 65, because its crowd detectors are skipped, so the cap is a backstop for custom weights.) Set a lower cap (for example 35) to stop IP-only challenges as well. Configuration validation rejects a cap at or above the block threshold. Decoy hits on the request itself are direct evidence and always count. Prefix, ASN and JA4 keys are aggregate and cannot bypass the cap.

A session is **established** once the application has accepted it, meaning it drew a 2xx response. Redirects do not count, because apps commonly answer an invalid session with a redirect to the login page. Bindii's own responses (decoys, the tarpit, challenges) do not count. Unvalidated tokens and the user agents sent with them never count towards the shared IP test, because an attacker could otherwise invent a new bearer token or User-Agent per request to make its own IP look shared (`TestSessionChurnCannotFakeSharedIP`, `TestRedirectDoesNotEstablishSession`). A page that answers 2xx whatever token it is sent establishes any token, so on a site with public pages a client can still make its own IP look shared. What it did is then judged as a shared IP's would be; decisions already made about it stand. Established sessions are remembered in a set bounded by the store capacity.

Session windows are not created for an IP that already carries 64 distinct sessions in the short window, so one client churning session tokens cannot flush other clients' history from the store.

### Fingerprints that visitors have too

A correlation key is an actor key: what one address does with it counts for the next, which is how a client that rotates its address is caught. A visitor may have the same fingerprint, though. An address that has had nothing rejected and has hit no decoy in the last minute stays below the tarpit threshold, whatever its correlation key, network and TLS stack add (reason `shared_fingerprint_safeguard`), so it can be challenged at most. What it does by itself is not limited. If at least two addresses with the key have done nothing wrong, and more than those that have, the key counts as an aggregate key, and `cross_ip` is disabled for it. The mistyped passwords of many people who sign in are nothing wrong for that ([scenarios.md](scenarios.md#decisions-on-a-fingerprint)): in the morning, somebody in every office with the same company browser gets it wrong. Nor do they count as rejected for an address where many people sign in, such as a school, and neither do forms that somebody is still filling in (`evt.PayloadSimilar` in [scenarios.md](scenarios.md#expressions)).

### Common fingerprints

Scores on a `common` correlation key (more than 50 distinct IPs in 10 minutes, by default) are discounted to a quarter, and `cross_ip` is disabled for them.

## Configuration

```yaml
scoring:
  enabled: true
  session_cookie: ""            # empty: hash the Authorization header
  keys: [ip, correlation, session, prefix]
  windows: { short: 60s, long: 30m }   # fixed bucket layout
  max_entries: 200000
  queue_size: 8192
  thresholds:
    challenge: 40
    tarpit: 60
    block: 80
  weights:
    probe_mutate_retry: 25
    payload_mutation: 20
    error_feedback: 20
    enumeration: 20
    machine_cadence: 15
    decoy_hit: 60
    cross_ip: 0.5
  shared_ip:
    min_sessions: 5
    min_user_agents: 5
    ip_only_cap: 79             # below block: mixed-user IPs are never blocked on IP-only evidence
```

Thresholds, weights, keys, the shared IP safeguard, the session cookie and `enabled` reload without a restart.

## Baseline tuning

`TestBenignReplayBaseline` replays a deterministic, sanitised benign corpus of about 57,500 requests over 20 minutes: 150 browsers loading pages and assets with think time (with occasional 404s, 401s and a checkout validation error and fix), 40 mobile apps polling, 5 services posting events several times a second, 60 users behind three shared NAT addresses, and 3 crawlers walking product pages. With default settings:

| Percentile | Score |
| --- | --- |
| p50 | 0.0 |
| p99 | 19.4 |
| p99.9 | 21.4 |
| max | 21.9 |
| at or above challenge (40) | 0 requests (0.000%) |

The test fails if more than 0.1% of benign requests reach the challenge threshold. The highest benign scores come from crawlers walking sequential product ids (enumeration on their IP) and services whose correlation key spans several IPs. Allowlisting verified crawlers and service ranges removes both. The adversarial tests show a fuzzing loop crossing the tarpit threshold, proxy-rotating agents caught through their correlation key, and enumeration scans contributing their full weight.

## Request bodies

The payload signature covers up to 8 KB of the query and the first 4 KB of the inspected body prefix (`proxy.max_request_body_inspect`), at most 256 tokens of each. Encoding indicators look at the first 512 bytes of the path and 8 KB each of the query and body, and query keys at the first 256 parameters. From a query longer than 8 KB, the start of each parameter is taken, with the 8 KB shared between them, and encoding indicators also look at its first 8 KB as sent. Of a longer text, the last 512 bytes are searched for a password, too, and, once the answer says something about a password, the first 64 KB of what is inspected. That takes a few milliseconds at most, and only for requests with a field for a password. If a longer request is refused with an error where people sign in, it counts as a guess of its own. Padding makes other things that somebody tries out similar at most, and that counts less, but it does not hide them. What it can hide is a password after the first 64 KB of a form that is answered with 200 or a redirect. Apart from that search, the cost of scoring a request's text does not grow with its size (`TestInspectionCostIsBounded`). An `Authorization` value or session cookie longer than 8 KB is not treated as a session. The prefix is read before the inspection budget starts, and only when the request declares a `Content-Length`, so streaming bodies (chunked uploads, gRPC, HTTP/2 streams without a length) are never buffered and cannot stall a client that waits for the server. The start of such a body (as much as `max_request_body_inspect`, at most 64 KB) is noted while it goes to the application, and count once that has answered: what somebody tries out is seen without a `Content-Length` as well, but the request itself is not stopped for what its body holds. If neither scoring nor scenarios are enabled, no body is read.

## Metrics

`Engine.Stats()` reports observed, dropped and scored events and the store's entries per key kind, evictions and expiries. They are exported to Prometheus as `bindii_state_entries{key_kind}` and `bindii_state_evictions_total`.

## Performance

`BenchmarkObserve` records an event in about 0.37 microseconds and `BenchmarkScore` scores a request across four keys in about 1.7 microseconds, well inside the 1 ms inspection budget. Recording happens on background workers.
