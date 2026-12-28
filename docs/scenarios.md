# Behavioural scenarios

Scenarios describe multi-step attack patterns in YAML, without writing Go. They match single events, aggregates or ordered sequences of HTTP events and produce decisions. Scenarios run asynchronously on the event stream after each response completes, or its client has not read on for a second, so they never add response latency; their decisions apply to subsequent requests through the decision store ([decisions.md](decisions.md)).

## Format

```yaml
name: bindii/agentic-probe-mutate-retry   # namespace/name
description: Client repeatedly retries the same endpoint with mutated payloads after error responses.
type: leaky            # trigger | leaky | counter | sequence
version: 1
filter: "evt.Rejected && evt.OftenRejected && evt.Status != 404 && evt.PayloadChanged"
groupby: evt.Client.CorrelationKey
distinct: evt.PayloadSig
capacity: 8            # leaky: bucket size
leak: 10s              # leaky: one unit leaks per interval
window: 2m             # counter and sequence window
threshold: 12          # counter threshold
min_distinct: 6        # distinct values required before firing
labels:
  category: agentic-attack
  confidence: medium
decision:
  action: tarpit       # log | challenge | tarpit | block
  duration: 30m
  scope: correlation   # ip | correlation | session | prefix
  others: challenge    # for addresses with this fingerprint that took no part: none | challenge | tarpit | block
reentry_guard: 5m      # do not re-fire for the same group within this period
```

| Type | Fires when |
| --- | --- |
| `trigger` | A single event matches the filter (for example a decoy hit) |
| `leaky` | A leaky bucket per group overflows `capacity`. With `distinct`, only new distinct values add to the bucket: those not seen for as long as a full bucket takes to drain |
| `counter` | Matching events (or distinct values, with `distinct`) within `window` reach `threshold`. With `spread`, the distinct values must also have come first from at least `min_spread` different values of that field |
| `sequence` | Ordered `steps` occur in order within `window`, each matching its filter `count` times (default 1), within the step's own `window` (windows slide: an older event stops counting), and starting within `max_gap` of the previous step. Every order of events that fits is found, also when the client began the sequence before and did not finish it |

```yaml
name: bindii/recon-then-exploit-chain
type: sequence
groupby: evt.Client.IP
window: 10m
steps:
  - name: recon
    filter: "evt.Status == 404"
    count: 10
    window: 60s
  - name: probe
    filter: 'evt.Path matches `^/(actuator|\.git|\.env|server-status)`'
    max_gap: 2m
  - name: exploit_retry
    filter: "evt.Status in [400, 403, 406, 500] && evt.PayloadChanged"
    count: 5
    max_gap: 2m
decision: { action: block, duration: 1h, scope: ip }
```

With `spread: evt.Client.IP`, a counter tells one client that changes its address from many that have something in common. Of the group's distinct values, only the first occurrence counts for the address it came from, so a hundred visitors who meet the same three errors have a spread of three at most:

```yaml
type: counter
filter: "evt.Status >= 400"
groupby: evt.Client.CorrelationKey
distinct: evt.PayloadSig
spread: evt.Client.IP
window: 10m
threshold: 12        # at least 12 different requests that failed,
min_spread: 8        # from at least 8 addresses that each brought a new one
```

With `burst`, distinct values that come together weigh less. A page sends a dozen different requests before it has any answer, so they are no reaction to one. If the backend is down, they all fail, and would look like as many attempts to someone who only counts:

```yaml
type: leaky
filter: "evt.Rejected && evt.PayloadChanged"
groupby: evt.Client.IP
distinct: evt.PayloadSig
burst: 1s
capacity: 8
leak: 10s
```

A value weighs a tenth if its request came before the last one that counted in full was answered, and within `burst` of it. Whoever tries one thing after the other counts in full, however fast, and batches add up too. In a counter, a value counts when it first comes, not each time that it is repeated. `burst` is at most 5 seconds, and cannot be used with `spread`.

With `cleared_by`, a distinct counter takes a value out again when an event that matches this expression has it. What works after all was no guess:

```yaml
type: counter
filter: "evt.Status in [401, 403, 404]"
groupby: evt.Client.IP
distinct: evt.Path
cleared_by: "evt.Status in 200..299 && evt.Method != 'OPTIONS'"   # signed in, or created the file it had asked for
window: 1m
threshold: 30
```

Only an answer of the application clears a value, and only for the host that was asked. `cleared_by` cannot be used with `spread` or `decision.others`, which keep count of who took part.

`groupby`, `distinct` and `spread` take a plain event field such as `evt.Client.IP`, `evt.Client.CorrelationKey`, `evt.SessionKey`, `evt.Path` or `evt.PayloadSig`, so group keys stay bounded. `groupby` defaults to `evt.Client.IP`.

**IPv6:** every IPv6 host has a /64 and may send each request from another address of it, so `groupby: evt.Client.IP` counts the addresses of one public /64 as one client, like the people behind one IPv4 address. With `scope: ip`, the decision is for the one address if nothing that counted came from another, and for the whole /64 (scope `cidr`) if something did, or as soon as the client goes on from another. In filters, `distinct` and `spread`, `evt.Client.IP` is the exact address. The addresses of an internal network (`fd00::/8`) count one by one, and so do allowlisted clients and IPv4 addresses behind NAT64 (`64:ff9b::/96`). Somebody who has many /64 networks (a home connection often has 16 or 256) and pretends to be another browser each time is as many clients, as with many IPv4 addresses.

People who share a public /64 suffer from one another as they do behind one IPv4 address. That can be the servers of different customers at some hosters, and the colleagues in an office who use an internal application with public IPv6 addresses. If all visitors of an application come from such a network, raise the thresholds of the scenarios with `groupby: evt.Client.IP`, or allowlist the network.

### Decisions on a fingerprint

A correlation key is a fingerprint, not an identity. Behind a proxy that ends TLS it is little more than the browser, its version and its language, and until more than 50 addresses use it within ten minutes it does not count as common. Whoever has the same browser as an attacker, who may have chosen it for that reason, would suffer from a decision on the key.

`others` tells the two apart. It needs `scope: correlation` and `groupby: evt.Client.CorrelationKey`. The addresses that took part in what the scenario matched (at most the latest 64) each get a decision with `action`, for the fingerprint at that address (scope `client`): colleagues behind the same address who use another browser are not held, and an IPv6 host is held at every address of its /64. Taking part means at least three of the events that counted, or five for an address that the application often refuses while it does not refuse the others with the fingerprint, unless it uses tricks (`evt.Evasion`) or the scenario has `spread` (in an outage, errors from 500 on at an endpoint that has served the address before do not count for that, because everybody gets them; if there is nothing else, the scenario does not match, unless one address passes the threshold alone; see `evt.Outage` for what an outage is), or all of them if the scenario needs fewer. Whoever goes on after a match is held as soon as it has that many, for as long as an event counts (the `window`, or the time in which a leaky bucket empties), also if the scenario does not match again. A repeated value counts for nobody, so a visitor who misses the same icon as everyone else, or mistypes a password once while someone guesses them, takes no part.

Many visitors have the same browser, and at any time some of them mistype their password. So where people sign in with a user name and a password, it matters how many get in. If in the last one to two minutes, and in the last ten to twenty, at least three accounts with the same key got in at the same endpoint, and no more attempts were refused than accounts got in, plus four, they are a crowd. What is refused then counts towards nothing but the threshold for the address alone, and not at all with `spread`.

- Only requests that are alike in everything but the user, the password, and what a program has made, such as tokens, ids and times, are compared. If a form has something else that differs from person to person, such as their time zone, each group counts apart, and there may be too few for a crowd.
- An account counts once, however often and from wherever it is used, and an address adds at most four accounts and four refusals. If a user is refused more than four times without getting in, from wherever, that is no mistake.
- The form again, or a redirect back to it, does not count as getting in. An application that answers a wrong password with another redirect, or that sends on whoever is signed in already without a look at the password, makes it look as if everybody got in.
- Somebody who guesses from many addresses is refused far more often than people, and is held after about twelve guesses, as without a crowd. With ten accounts of their own and five addresses, about 80 pass. Where the application sends on whoever is signed in already, one account is enough: about 30 to 80 guesses at four users pass, and at hundreds of users as many as each address has alone, sixty in ten minutes.
- One address in a crowd is judged by what it does alone: at one guess every five seconds, it is held after about 17 of them, as without a crowd.
- Where many visitors have the same first password, their accounts cannot be told from one, so they are no crowd.

The same goes for people behind one address, such as a class that signs in when a lesson begins. Their mistakes do not make `evt.OftenRejected` true. `credential-guessing` counts them all the same: sixty or more in ten minutes, as in a big school, bring a challenge, which a browser passes by itself, but an app does not.

Other addresses with the same key get `others`, for the same time:

- `challenge` lets a person's browser through after a second, and stops a script that comes back from another address. If at least two other addresses, and more than had any part in it, used the key within `identity.correlation.common_window`, it is plain that visitors have it, and they are left alone.
- `tarpit` and `block` hold every address with the key, whoever has it.
- `none` leaves them alone in any case.

Without `others`, every address with the key gets the same `action`.

An address that takes part while `reentry_guard` keeps the scenario from repeating itself still gets its decision. All bundled scenarios with scope `correlation` have `others: challenge`; set `scenarios.overrides.<name>.decision.others: tarpit` to hold every address with the key.

## Expressions

Filters are compiled at load time with [expr](https://github.com/expr-lang/expr) in a fixed environment that exposes only `evt`:

| Field | Type | Notes |
| --- | --- | --- |
| `evt.Time`, `evt.TimeMs` | int | Unix seconds and milliseconds |
| `evt.Method`, `evt.Host`, `evt.Path`, `evt.RawPath` | string | `Path` is normalised: decoded, cleaned and with ids replaced (`/users/{int}`), so `/%2eenv` and `/x/../.env` are both `/.env`. `RawPath` is as sent |
| `evt.QueryKeys` | []string | Sorted parameter names |
| `evt.Status`, `evt.RespBytes`, `evt.PayloadSig` | int | `evt.Status` is 0 when the client went away before the application answered. `evt.RespBytes` is what was sent until the event was recorded, less than the whole response if the client has paused for a second |
| `evt.PayloadChanged` | bool | Payload differs from the previous one that the group sent to the same endpoint, apart from ids, numbers and times (method and path; ids, and path segments that do not look like a name, count as payload). False for the first request to an endpoint, and after requests to 16 others. Needs `groupby` on IP, correlation key, session key, prefix or JA4 (enforced at load) |
| `evt.PayloadSimilar` | bool | It does, but most of it is the same: the next event for a webhook, a long text that is saved again, the next value of a sensor. Or it is a form that somebody is still filling in: many pages send what is there after each field or each few letters, and the application refuses it (400 or 422) until it is complete. That is so if at least half of the latest sixteen forms that the address had refused there go on with an earlier one, with the same path and query (but for the time, which some pages add as `_`, `t` or `ts`, for example), and with all that was in its fields and more. Forms in JSON and URL encoding up to 8 KB, with up to 40 different fields, are compared. `evt.PayloadChanged` is false for a form that has grown no faster than somebody types (a tenth of a second for each request), because many people may be at it, nor does it count for `evt.OftenRejected`, `evt.OftenAccepted` and `evt.MostlyAccepted`. The first of a form is taken out of the first two when the same client goes on with it, twelve times a minute for an address. A form with the same name twice in one object is none of these, because applications differ in which value they take. An address can begin twelve such forms a minute, at whatever endpoints; beyond that, each that is new counts in full. With `burst`, such a payload weighs a tenth, and so does one in which only numbers differ from any that counted in full, as when a dashboard shows another hour. A payload that weighed a tenth for being similar to the one before counts in full if it comes again after another one. Another password or code, or the same one for another user, is never similar, unless it was not refused with an error and only some of the fields for a user name are the same. Needs the same `groupby` as `evt.PayloadChanged` |
| `evt.ServedBefore` | bool | The application has accepted a request (2xx) to the same endpoint from the same address before, so an error there may be its own fault. The latest 16 endpoints of an address are remembered, and for longer the exact pages that it got with `GET` or `HEAD` (2xx or 304), query included |
| `evt.Outage` | bool | The application has served the address there before (`evt.ServedBefore`), answers with a status from 500 now, and has failed within the last ten minutes for exactly what worked at least twice before, or for three different requests that worked once: the same requests, whoever sends them, but for times and for ids that only number requests. That has to be at the same endpoint, or at three others of the site, because one page may be broken for years. A request with another number, or one that fails for others as well, is no sign of an outage, nor is a single one that worked once, because creating the same thing twice fails, too |
| `evt.OftenRejected` | bool | The application has rejected (`evt.Rejected`) a good part of the latest requests that the group sent to the same endpoint before this one: the last two, for example, or every other one, but not one in ten. Of about the latest sixteen it has to be more than three in eight, unless it was a password: where a department sends the same form all day, two in a row are nothing special. If one address is refused as often as that, what others with its fingerprint send is no excuse for it. An application that sends everything to one endpoint, an import or a spreadsheet for example, has something new in every request, and now and then one is refused. False for a password that somebody mistypes among many who sign in from the same address ([Decisions on a fingerprint](#decisions-on-a-fingerprint)). Needs the same `groupby` as `evt.PayloadChanged` |
| `evt.OftenAccepted` | bool | The application has accepted at least five in eight of about the latest sixteen requests that the group sent to the same endpoint before this one, and there have been eight. For a 404 it is enough if that is so for what the group has asked for in the same folder, such as `/api/items/` for `/api/items/ab-17`, but not at the top of the site. An attacker can send good requests as well, about two for each bad one, or fewer where others in the group send them. Needs the same `groupby` as `evt.PayloadChanged` |
| `evt.MostlyAccepted` | bool | The application accepts nearly all that the address asks it for, at whatever endpoint: of about the latest 32 requests before this one, at most one in eight was refused (`evt.Rejected`), and there have been eight. Assets do not count, nor do errors that say nothing about the request, and wrong forms and unknown codes where most is accepted (`evt.OftenAccepted`). For an address that has sent fewer, and has not been refused yet, the requests of all with its fingerprint decide. An attacker who mixes in that many good requests, about seven for each bad one, passes for a visitor |
| `evt.SessionKey`, `evt.ContentType` | string | |
| `evt.MatchedRule` | string | Rule id from an upstream WAF or application when one is exposed; empty unless an integration sets it |
| `evt.IDValue` | int | Last numeric path segment (the object id in `/orders/1042`), 0 when none. Useful for id walks; the behavioural engine's `enumeration` detector also scores sequential walks |
| `evt.Object` | int | A hash of the endpoint and of the numbers that say which object of it is meant: in the path (`/invoices/1001`, `/reports/1001.json`), and in fields of the query and the body that are named for one (`id`, `user_id`, `orderNo`), otherwise 0. Hashes and UUIDs do not count, because nobody can guess them, nor do paths with three numbers or more, as the pieces of a map have. For `distinct` |
| `evt.OftenCreates` | bool | A good part of the latest requests of the group have created something (201, or an accepted `PUT`): two of the latest few, or one in five. Such a program looks whether an object is there before it creates it. Needs the same `groupby` as `evt.PayloadChanged` |
| `evt.Encoding` | string | Comma-separated encoding indicators (`percent`, `double`, `unicode`, `case_toggle`, `comment`, `traversal`, `null_byte`, `html_entity`, `base64`) |
| `evt.Evasion` | string | Those of `evt.Encoding` that are tricks, which ordinary requests hardly ever have: `double` (an escaped escape, `%2527`), `unicode` (`%u0027`, or `\u0053` for a character that JSON encoders leave alone), `case_toggle` (`SeLeCt` as a word of its own, not letters within a random token), `comment` (`/**/`, or `--` that cuts off an SQL statement) and `html_entity`. Source code and templates have all of them, so what is in a long body (from 2 KiB) or a `PUT` counts only if the application refuses the request. In the URL they always count |
| `evt.KnownEndpoint` | bool | The application is known to have an endpoint at this method and path: it has answered with success (2xx or 304) there lately, to anyone, or the conflict check for decoys has found it. Each route has its own. A 404 is about something else then, such as a language model that is not there |
| `evt.Guess` | int | A hash of the user name and the password, code or card number, if the request has such a field and the answer judges it (400, 401, 402, 403, 422, or no error where people sign in), otherwise 0. The same combination has the same hash until Bindii restarts, whatever else is in the request. For `distinct` |
| `evt.Key` | int | A hash of the API key, if the request has one and the application refuses it with 401 or 403 (`Authorization` with `Bearer`, `Token` or `ApiKey`, `X-Api-Key` and the like, or `api_key`, `access_token` and the like in the query), otherwise 0. Tokens with claims in them (`eyJ...`), session cookies and signatures are no keys. For `distinct` |
| `evt.PasswordRetried` | bool | The group has sent the same request before with another password, and it was answered with success (2xx, but not 201). Many applications say only in the data that a password was wrong, which Bindii does not read. The same request is one in which nothing else differs, to the letter, except tokens of the page, nonces and timestamps. If it names no user, the cookies and `Authorization` have to be the same as well, and only paths where people sign in, unlock, verify, confirm or activate something count. Paths where a password is only checked (`strength`, `generate`) never do. Nor does a password that somebody still types, one longer than 64 characters, which the page has encrypted, or a field called `pass` where nobody signs in, which may be a ticket. `evt.Guess` is set then as well. Once or twice says nothing: count them, and see `credential-retry` for who else does that |
| `evt.Passwords` | int | How many different passwords for one user there are in a request to sign in, if there is more than one, otherwise 0. That is one to a path as above, or in GraphQL with a word like `login` in it. Only fields with the same name count (`password1` and `password2` are the same). `evt.Guess` is set then as well |
| `evt.Sprayed` | bool | A form was answered with a page and 200, and the group has just sent the same password with another user name. That may be somebody who tries one password for all users, or people whose application gave all of them the same one and does not redirect them when they have signed in. Needs the same `groupby` |
| `evt.Rejected` | bool | The application turned the request down for what it asked, so a client can learn from the answer: another password for the same user, where people sign in, answered with the form again or a redirect back to it (see Guesses in [scoring.md](scoring.md)), or a status from 400, but not 401 unless the request carried a password (basic authentication, or a field for a password or a code) or its path is one where people sign in (otherwise the session has expired, whatever is asked for), not 408, 413 or 429, not 502 and above (a gateway answers because the application is down), not a server error for a request that worked before, or that failed for two other hosts as well (the application is broken), not a 404 for a page that the same host had, or for any page while the whole site is away (see [scoring.md](scoring.md)), and no answer of Bindii itself, such as a challenge |
| `evt.Decoy`, `evt.IsAsset`, `evt.BrowserLike` | bool | |
| `evt.Score` | float | Behaviour score from the scoring engine |
| `evt.Client.IP`, `.JA4`, `.H2Fingerprint`, `.HeaderFP`, `.UserAgent`, `.ASNOrg`, `.Country`, `.Prefix`, `.CorrelationKey` | string | |
| `evt.Client.ASN` | int | |
| `evt.Client.IsDatacenter`, `.IsTorExit`, `.CommonKey` | bool | |

Operators: comparisons, `&&`, `||`, `!`, `in [..]`, `contains`, `startsWith`, `endsWith` and `matches`. Helpers: `lower(s)`, `upper(s)`, `contains(s, sub)`, `hasPrefix(s, p)`, `hasSuffix(s, p)`, `len(s)`, `entropy(s)` (bits per byte), `encodingDepth(s)` (how many times `s` percent-decodes) and `hasEncoding(evt.Encoding, "double")`.

Safety limits, enforced at load time because scenarios can come from feeds:

- No builtins beyond the helpers above; no file, network or reflection access.
- Unknown fields and type mismatches are compile errors; filters must be boolean.
- At most 256 AST nodes and 2,048 characters per expression.
- `matches` needs a constant pattern of at most 512 characters, compiled as RE2 (linear time; no backreferences), so patterns cannot cause ReDoS. At most 8 `matches` operators per expression.
- String fields are truncated to 4 KiB before evaluation, so a filter's cost depends on the event shape, not on attacker-chosen lengths.
- What is valid and does nothing is a warning, in the log and from `bindii scenarios validate`: a `decision` with an action other than `log` and no `duration` (nobody gets it, matches are only logged), and `evt.PasswordRetried` or `evt.Sprayed` with a `groupby` for which they are never true.
- Bounded numbers: `capacity` up to 10,000, `threshold` up to 100,000, windows up to 24 h, decision durations up to 30 days, up to 16 sequence steps and 16 labels; files up to 256 KiB.
- Write regular expressions as backquoted raw strings (`` `^/\.env` ``) to avoid double escaping.

## Engine

- Filters run before any state is touched, so traffic that does not match a scenario never creates or evicts its groups. Sequences only create a group when an event matches their first step.
- Per-scenario, per-group state lives in bounded LRU maps (`scenarios.max_keys`, default 10,000 groups per scenario), and each group's state has a fixed maximum size whatever the scenario says:
  - leaky bucket: a level and a timestamp, plus at most 256 distinct hashes when `distinct` is set;
  - counter without `distinct`: a ring of 32 time buckets over the window (the window is approximated to within 1/32), so a `threshold` of 100,000 costs the same as 5;
  - counter with `distinct`: at most 256 distinct hashes (distinct thresholds and `min_distinct` are capped at 256 at load time), and with `spread` the latest `min_spread` sources;
  - sequence: for each step, when the run up to it began, and the times of the events that count towards it, at most 256 for all steps together. Steps whose counts do not fit in that are counted in 32 time buckets, like a counter.

  A group with as many distinct values from as many addresses as are remembered takes up 25 to 50 KiB. All groups of all scenarios together, and what is remembered of clients for `evt.OftenRejected` and the like, take up no more than half of `state.max_memory_mb`: beyond that, those that have not been seen for longest are forgotten first. The work per event per scenario is bounded by the same constants, which keeps the per-event budget enforceable.
- Idle state is swept.
- Hits expire by timestamp regardless of arrival order, so late events (responses complete out of order) cannot pin counts.
- `evt.PayloadChanged` and `evt.OftenRejected` are computed once per event from a shared, bounded store of what each group sent to its latest 16 endpoints, not by every scenario.
- Matches whose decision scope has no value (for example `scope: session` on a request without a session) are dropped.
- Each event is evaluated against every enabled scenario within `scenarios.budget` (default 200 microseconds). When the budget is exceeded the remaining scenarios are skipped for that event and counted (`bindii_scenario_budget_exceeded_total`). The starting scenario rotates per event so that, under sustained pressure, skipping is spread across all scenarios rather than always hitting the same ones.
- Scenarios receive every request whether or not behavioural scoring is enabled.
- Panics in a scenario are recovered; a scenario that panics three times is disabled and reported.
- Events reach the engine through a bounded queue (`scenarios.queue_size`); a full queue drops and counts events rather than slowing responses. `bindii status` says so for ten minutes, and `bindii_events_dropped_total` counts them: watch it, because what is dropped is not looked at.
- Decisions respect the rollout mode and allowlists ([rollout.md](rollout.md)) and go to the decision store.

`BenchmarkEngine50Scenarios` processes about 55,000 events per second through 50 loaded scenarios on one core, above the 10,000 per second target.

## Loading and hot reload

```yaml
scenarios:
  enabled: true
  bundled: true                              # the starter ruleset embedded in the binary
  dirs: [/etc/bindii/scenarios]              # local scenarios
  feed_dirs: [/var/lib/bindii/feeds/scenarios]   # managed by feeds
  disabled: []
  overrides:
    bindii/agentic-probe-mutate-retry:
      decision: { action: log }
  max_feed_action: tarpit                    # feed scenarios cannot exceed this unless overridden locally
  budget: 200us
  queue_size: 8192
  max_keys: 10000
```

- Load order is bundled, then local, then feeds. A later source with the same `name` replaces an earlier one only with a strictly higher `version` (a local scenario always replaces a bundled one of the same name). Feeds never replace a local scenario, and the `bindii/` namespace is reserved for bundled and local scenarios, so a feed cannot replace or weaken the starter ruleset. Local overrides and `disabled` always win. If two local files have the same `name` and `version`, the first counts and the other is reported as an error. A name under `disabled` or `overrides` that no loaded scenario has is a warning in the log and from `bindii scenarios list` and `validate`.
- `trigger`, `leaky` and `counter` scenarios must have a filter, so a scenario cannot match every request by omission.
- Each origin (bundled, local, feed) can install at most 500 scenarios.
- If a source directory is briefly missing (an atomic feed swap) or a subdirectory cannot be read, the scenarios loaded from it keep their last good versions and the problem is reported, rather than being unloaded.
- Feed scenarios are capped at `max_feed_action` unless a local override sets the action. `feeds.allow_scenario_actions_above` is another name for this setting; if both are changed from the default, the stricter counts.
- Directories are watched and reloaded on change (500 ms debounce), and rescanned every five seconds so directories created after start (or added by a configuration reload), and changes for which the system sent no event, are picked up. Invalid files are skipped and reported with file, line and field; the rest load. A previously valid file that fails to reload keeps its last good version. A scenario keeps its state across a reload only if its whole definition is unchanged; any edit, even without a version bump, starts it fresh.
- Only regular files are loaded: FIFOs and devices named `*.yaml` are skipped, and files are opened non-blocking. A link to a scenario file, or to a directory inside the source, is as good as the file or directory, so a mounted Kubernetes ConfigMap works. A link to a directory elsewhere is reported and not followed. Feed directories never follow symlinks, including a symlink swapped in between the directory walk and the open (`O_NOFOLLOW`).

## CLI

```sh
bindii scenarios list [--json]                 # name, type, source, version, enabled, decision
bindii scenarios validate [paths...]           # files, or directories as the daemon loads them: errors with file, line and field; exit code 2 on errors
bindii scenarios test <scenario|all> <events.jsonl> [--file scenario.yaml]
```

`scenarios test` replays JSON lines (`time`, `ip`, `correlation_key`, `common_key`, `ja4`, `user_agent`, `session_key`, `method`, `host`, `path`, `query`, `body`, `content_type`, `headers`, `status`, `response_type`, `location`, `known_endpoint`, `broken`, `outage`, `decoy`, `score`, `took_ms` until the request was answered, and `by_bindii` for one that Bindii answered itself) and prints each match. What a scenario goes by has to be in the recording: `headers` (an object, such as `{"Cookie": "..."}`) for basic authentication, API keys and attacks in a cookie, `response_type` and `location` (where a redirect leads) for passwords that are not refused with an error, `known_endpoint` for `evt.KnownEndpoint`, and `broken` and `outage` for errors that are not the fault of the request (a server error although a request like that worked before, or for others as well, or a 404 for a page that was there; exactly the same worked twice, see `evt.Outage`). Leave out what you do not know. `test/scenarios/benign.jsonl` (about 1,400 benign browsing events, including visitors with the same uncommon browser and a dashboard whose session has expired; no matches expected) and `test/scenarios/agentic.jsonl` (fuzzing, encoding rotation, schema fuzzing, error chasing, enumeration, secret and MCP recon, proxy rotation, a decoy hit and a scanner user agent) are replay fixtures with expected match counts checked in `TestScenariosTestReplayFixtures`. `agentic-machine-cadence` is log only and needs a sustained minute of traffic, so it is covered by unit tests rather than the fixture.

## Starter agentic offensive framework ruleset

The bundled scenarios under `scenarios/bindii/` are behavioural, not tool-name signatures, because user agents and headers are trivial to change.

Several open-source projects describe themselves as autonomous or agent-driven penetration testing systems built on language models:

- [PentAGI](https://github.com/vxcontrol/pentagi): "fully autonomous AI agents system capable of performing complex penetration testing tasks".
- [HexStrike AI](https://github.com/0x4m4/hexstrike-ai): an MCP server that lets AI agents "autonomously run 150+ cybersecurity tools".
- [Strix](https://github.com/usestrix/strix): an "open-source AI penetration testing tool".
- [CyberStrike](https://github.com/CyberStrikeus/CyberStrike): an "AI-powered offensive security harness for automated penetration testing".
- [ARTEX](https://github.com/BaaRai/ARTEX) (continuation of Autumn-27/ARTEX): an "AI autonomous penetration testing system" built from multiple LLM agents.

By their own descriptions these projects drive conventional scanners and HTTP tools from an agent loop: the agent issues a request, reads the result (status code, error body, tool output), decides on the next step and repeats. Over HTTP that loop produces the patterns the ruleset looks for: bursts of failures on one endpoint with a changed payload each time, encoding variants of a similar payload, many distinct paths or object ids in a short time, probes for secrets and for MCP or LLM endpoints, and the same client fingerprint from several addresses. The scenarios target those observable behaviours rather than any one tool, so they also catch scripted attackers who are not using an LLM. No claim is made about the internals of any project beyond its public description.

Three of them ask whether a client learns from the errors it gets: `agentic-probe-mutate-retry`, `agentic-error-feedback-chase` and `agentic-proxy-rotation`. They count only answers that say something about the request (`evt.Rejected`), and the first two, like `agentic-api-schema-fuzzing`, only where the client is refused often (`evt.OftenRejected`). During an outage in which every page answers 500, or where one part of a page has never worked, visitors with the same browser are not taken for one rotating client either. What a page sends at once weighs little in the first two and in `agentic-api-schema-fuzzing` (`burst`), so a visitor who opens a few pages while the backend is down is left alone.

| Scenario | Type | Catches | Expected false positives | Tuning |
| --- | --- | --- | --- | --- |
| `agentic-probe-mutate-retry` | leaky, correlation | Repeated failures on the same endpoint, each followed by a materially different payload (at least 6 distinct payloads overflowing a bucket of 8 that leaks every 10 s) | Developers debugging an API by hand-editing requests; integration tests that send invalid inputs on purpose; import jobs with a bug that has every row refused; a page that keeps sending something new to an endpoint that is broken, one request after another; an office behind one address whose people all send a form that fails for everyone, about one every ten seconds or faster; several people behind one address who open different dashboards within seconds while their source of data is down (one dashboard, or people who come one after another, do not match); a page that sends more than about fifteen different requests to one endpoint over HTTP/1.1, which are all refused; a dashboard with ten or more widgets that each load from one endpoint on a timer of their own, if all of them are refused with 400 or 500 from the start; a script that looks up one number after another inside a query (`jql=id in (10037)`), every other of which the application refuses; a program that signs in under one user name with a new password each time (a job token, a turnstile that sends the number of a ticket as one), if the application answers with a page and not with data | Raise `capacity`/`min_distinct`; allowlist test runners and your own offices; see [Incident response](operator-guide.md#incident-response) |
| `agentic-encoding-rotation` | counter, correlation | Four or more distinct tricks or combinations of them (`evt.Evasion`: double encoding, needless unicode escapes, case toggling, SQL comments, HTML entities) within 2 minutes. In long bodies and files that the application accepts they do not count (see `evt.Evasion`), so an attacker who pads each request gets by this one, though not by those that go by rejections | Security scanners you run yourself; rarely, apps that legitimately submit HTML entities | Allowlist your scanner; raise `threshold` |
| `agentic-error-feedback-chase` | counter, correlation | Fifteen distinct mutated payloads drawing errors below 500, or refused where people sign in, within a minute | Form-heavy apps where users repeatedly fail validation (usually far slower); about eight people behind one address with the same browser, each with another dashboard whose source of data is down | Raise `threshold`; set `action: log` while tuning |
| `agentic-rapid-enumeration` | counter, IP | Thirty distinct normalised non-asset paths for which the application answers 401, 403 or 404 within a minute, and does not serve or create for the same client meanwhile. A 404 for a page that was there a moment ago, as while the application is replaced, does not count (`evt.Rejected`), nor does a 401 for what the same address had before (`evt.ServedBefore`): the session has ended, after a restart of the application perhaps everybody's. 400, 405, 422, 500 and 501 count only for a path behind the name of a script (`/search.php/x`) and with a query or a `POST` body: many scripts take any path there, and whoever adds another each time tries things out at one endpoint without seeming to. So `docker push`, WebDAV and S3 clients, and `git` or `apt` with a password, do not count, nor do the files that file managers ask for (`._name`, `desktop.ini`). Paths requested together weigh a tenth (`burst`), as when a page whose session has expired asks for all it shows. Sequential object-id walks (`/orders/1000`, `/orders/1001`) collapse to one normalised path; `object-enumeration` is for those, and the behavioural engine's `enumeration` detector scores them as well | Broken links after a migration hit by crawlers; shared NAT with many users hitting stale bookmarks; a program that goes through many pages of an application with paths like `/index.php/page?action=raw` while all of them fail; build tools (Go, Maven, Gradle, pip) that ask a package repository for what it does not have; `rclone copy --no-traverse`, which asks an object storage for each file before it copies any | Raise `threshold`; verified crawlers can be allowlisted. Allowlist the paths of a package repository (`allowlist.paths: ["/simple/"]`), or the addresses that build |
| `object-enumeration` | counter, IP, log only | Thirty objects by their number at one endpoint or several (`/invoices/1001`, `/invoices/1002`, `?user_id=7`) that the application refuses or does not have (403, 404, 410) within a minute, where it refuses a good part of what the client asks for. What it asks for at once weighs a tenth. If the application hands out the objects of others, there is nothing to see | Programs for which 404 is a good answer: an export that asks for the refund of each order, a list of contacts with pictures that few of them have, devices that ask for their next job, maps, an import that looks what is there already | Log only by default. Where nobody has a reason to ask for the numbers of others, set `action: challenge` or `block`, and allowlist your own programs |
| `agentic-api-schema-fuzzing` | leaky, correlation | Repeated 400/422 on JSON APIs with changing keys or types (8 distinct payloads overflowing 10) | Client releases with schema mismatches (bursts from many correlation keys rather than one) | Raise `capacity`; scope to API hosts in the filter |
| `agentic-machine-cadence` | leaky, IP, log only | Sustained non-asset requests above about 5 per second (a bucket of 300 leaking 5 per second fires after about a minute at 10 per second, or sooner when faster). This is a rate signal only; inter-arrival regularity (low variance) is scored by the behavioural engine's `machine_cadence` detector | Legitimate high-rate API clients and service-to-service traffic | Log only by default; allowlist service ranges |
| `agentic-proxy-rotation` | counter, correlation | At least 12 different failing requests, other than for assets, with the same non-common fingerprint within 10 minutes, new ones coming from 8 or more IPs. Visitors with the same browser who meet the same errors, such as a missing icon, do not add up, nor do forms that validation refuses now and then (400, 409, 412, 422) and codes that are looked up and unknown (404), as from the branches of a company, where most of what they send is accepted (`evt.OftenAccepted`). Old links, and pages that are not for everybody (403), do not count from an address that gets nearly all it asks for (`evt.MostlyAccepted`) | Pages that ask for many things that are not there, such as pictures of people who have none, opened by many people with the same uncommon browser; a form that fails for everyone, sent from many addresses with the same uncommon browser; a form that more than every third entry gets wrong; twelve visitors with the same uncommon browser who mistype their password within ten minutes, if hardly anybody gets in meanwhile | Raise `threshold` and `min_spread`; common fingerprints are excluded |
| `credential-guessing` | counter, IP | Sixty different combinations of user name and password, or codes, from one address within 10 minutes that the application refused, also with another `User-Agent` for each. If it answers without an error, that takes the form again, or a redirect back to it, and another password for a user, or (only with the form again) one password for many users. A few guesses at a time are what `agentic-probe-mutate-retry` is for. Another password for every user, codes, and whatever is answered with data (JSON) and no error are not seen: see `credential-retry` | A large office or school behind one address, where sixty people mistype their password within ten minutes, or sign in with the same initial password, a program that signs in to one account every few seconds and encrypts the password anew to less than 65 characters, or to one account with a password for each, at an application that shows a page at once and does not redirect; a script that adds sixty users with the same first password through such a form; thirty people who register within a few minutes and are refused twice each. They get the challenge, which a browser passes by itself. | Raise `threshold`; allowlist the address |
| `credential-retry` | counter, IP, log only | The same request with sixty different passwords from one address within 10 minutes that the application answers with success (`evt.PasswordRetried`), as many do for a wrong password as well. Not seen are another password for every user, codes, more than eight users in turn, requests with more than 500 fields, and whoever adds something new to each request: another field, an alias in GraphQL, or another `Host` if the application answers to any name (list the names of your sites in `proxy.routes` and leave `*` out, then others get a 404) | A class that chooses its passwords, vouchers for a network or an exam, a gateway that signs in to a hundred devices. Bindii does not read answers, so these look the same | Set `action: challenge` if nobody does that at your site |
| `credential-batch` | counter, IP | Three requests to sign in from one address within 10 minutes that each have five or more passwords for one user, as aliases in GraphQL and lists in JSON allow. Whoever counts requests sees only three. Another user for each password is not seen: that is also what a list of new accounts looks like | A program that signs in to several services for one user at a path like `/auth`, all at once, with a password each | Allowlist the address; raise `threshold` |
| `api-key-guessing` | counter, IP, log only | Sixty different API keys from one address within 10 minutes that the application refuses with 401 or 403 (`evt.Key`), as from somebody who goes through a list of keys that have leaked | An office whose tokens have all expired; a gallery whose links have a signature each that has expired; the jobs of a build server, each with a key of its own | Log only by default. Where the keys of an application do not expire, set `action: challenge` or `block` |
| `mcp-endpoint-recon` | counter, IP | A non-browser client requesting at least two MCP or LLM endpoints (`/mcp`, `/sse`, `/messages`, `/v1/chat/completions`, `/v1/models`, `/.well-known/mcp`) within 10 minutes that the site does not have: 404, 410 or 501, or 405 to a `POST`. One alone does not count, because MCP servers answer `GET` with 405 if they offer no stream, and 404 when a session has expired. An endpoint that works for the client afterwards does not count either, nor one that the site has (`evt.KnownEndpoint`): servers for language models answer 404 for a model that they do not have. A probe for `/mcp` or `/v1/chat/completions` alone meets a decoy, if the site has neither. Browser traffic to similarly named routes (a contact form at `/messages`, an EventSource at `/sse`) is excluded | Your own non-browser tooling probing for an MCP server; a client of your API with the wrong base URL | Allowlist the addresses of your tools |
| `secret-file-recon` | trigger, IP | A request for a secret file (`.env`, `.git/config`, `.aws/credentials`, SSH keys, `.npmrc`, `wp-config.php.bak`) at any status, or for a generic backup or settings filename (`config.json`, `backup.zip`, `db.sql`) for which the application answers 403, 404 or 410. `config.json` does not count from a browser, because pages read it when they start, and none of them does if the application has served it lately | A program that asks for a `config.json` that its site has never had | Usually leave as is |
| `decoy-hit` | trigger, IP | Any request to a decoy route | None by construction, provided decoys never overlap real content | `deception.decoys` ([deception.md](deception.md)) |
| `scanner-user-agent` | trigger, IP, log only | Publicly documented default user agents of scanners and agent frameworks (sqlmap, nikto, nuclei, ffuf and similar) | Authorised scans; trivially evaded, so a weak signal only | Leave as log |

### Guessed passwords and codes

A wrong password is a rejection like any other to `agentic-probe-mutate-retry`, `agentic-error-feedback-chase` and `agentic-proxy-rotation`, whatever the application answers: 401, 403 or 422, the form again with 200, a redirect, or an error in JSON. What counts as another guess is the user name together with the password, one-time code, PIN or card number ([scoring.md](scoring.md)). About ten in a row are enough, from one client or from several addresses with the same fingerprint, unless they are no more than the mistakes of many people who sign in at the same time (see [Decisions on a fingerprint](#decisions-on-a-fingerprint)). `credential-guessing` is for those who change their fingerprint each time.

Bindii does not replace the limits of the application, because it cannot see everything:

- If the application does not answer with an error, somebody who tries a list of user names, each with a password of its own (credential stuffing), looks like a class that signs in. So does somebody who tries out codes without a user name.
- gRPC answers every call with 200, and says only at the end of the response (`grpc-status`) whether it was refused. Bindii does not read that, so a wrong password or a call that is not allowed looks like any other. Limit attempts in the service.
- Fields whose names say nothing (`p`, `answer`, a GraphQL variable) are compared like all others. Words still count as different, numbers do not.
- Guesses that are slower than about one every ten seconds, or that come from many addresses with a fingerprint each, stay below every threshold. Lock accounts, or slow them down, after a few wrong passwords.
- If the application takes a password from the address (`/enter?user=ann&password=...`) at a path that does not look like one to sign in, and answers a wrong one without an error, guesses there are not seen. Programs show who they are in that way.
- Programs that sign in for many devices with one user name and another password each (`user=device&password=<token>`) look like somebody who guesses if they send that to a path to sign in and the answer is a page (`text/html`). RabbitMQ does so with GET, unless it is told to use POST, and asks for 200 whether the password is right or not. Answer with `text/plain` or JSON, or do not send such programs through Bindii.
- A client that signs in with an account of its own after every guess is refused less often than the scenarios ask for.
- If the application takes any path below an endpoint (`/api/search/x`), whoever sends each attempt to another one looks like an import or an export that fails. Only 401, 403 and 404 count then, and paths behind the name of a script.
- Whoever tries out vouchers or the like at no more than twelve a minute from an address, and sends each once or twice more with something added to the form, looks like people who fill in a form that is checked meanwhile. A password, or a code to sign in, always counts. Nor does Bindii see a list in one field that grows by one code each time; the application should limit how many it takes.

Decisions use the scope that follows the attacker best: correlation keys for behaviour that survives IP rotation, with a challenge for addresses that took no part, and IPs for reconnaissance that is cheap to repeat.
