package config

import (
	"maps"
	"strings"
	"testing"
)

// TestValidationLimits holds every rule at its limits: each good value is
// just inside, each bad one just outside, and the error names the setting.
func TestValidationLimits(t *testing.T) {
	const key = "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
	type with = map[string]string
	trusted := with{"server.trusted_proxies": "[10.0.0.0/8]"}
	tls := with{"tls.enabled": "true", "tls.certificates": "[{cert_file: c, key_file: k}]"}
	acme := with{"tls.enabled": "true", "tls.acme.enabled": "true", "tls.acme.domains": "[example.com]", "tls.acme.cache_dir": "/c"}
	collab := with{"collab.enabled": "true", "collab.endpoint": "https://c.example.org", "collab.receive_community_feed": "false"}
	community := with{"collab.enabled": "true", "collab.endpoint": "https://c.example.org",
		"collab.community_feed.url": "https://c.example.org/index.json", "collab.community_feed.trusted_keys": "[\"" + key + "\"]"}
	syslog := with{"observability.decisions_log.syslog.enabled": "true", "observability.decisions_log.syslog.address": "127.0.0.1:514"}
	signed := with{"allowlist.web_bot_auth.enabled": "true", "allowlist.web_bot_auth.authorities": "[example.com]",
		"allowlist.web_bot_auth.trusted_directories": "[\"https://bots.example.org\"]"}
	feeds := with{"feeds.enabled": "true"}
	source := func(fields string) string {
		return "[{name: a, url: \"https://f.example.org/i.json\", trusted_keys: [\"" + key + "\"]" + fields + "}]"
	}
	actions := []string{"log", "challenge", "tarpit", "block"}
	for _, c := range []struct {
		path      string
		good, bad []string
		with      with
		at        string // where the error is reported, if not at path
	}{
		{path: "server.listen", good: []string{":80", "[::1]:0", "127.0.0.1:65535"}, bad: []string{"80", "a b:80", ":65536", ":-1", ":http"}},
		{path: "server.shutdown_timeout", good: []string{"1ns"}, bad: []string{"0s", "-1s"}},
		{path: "server.shutdown_delay", good: []string{"0s", "5m"}, bad: []string{"-1s", "301s"}},
		{path: "server.idle_timeout", good: []string{"1s", "1h"}, bad: []string{"0s", "999ms", "3601s"}},
		{path: "server.max_connections", good: []string{"0", "64", "1000000"}, bad: []string{"-1", "63", "1000001"}},
		{path: "server.trusted_proxies", good: []string{"[10.0.0.0/8, \"::1\"]"}, bad: []string{"[10.0.0.0/33]", "[proxy]", "[\"::ffff:0.0.0.0/8\"]"}, at: "server.trusted_proxies[0]"},
		{path: "server.proxy_protocol", good: []string{"true"}, with: trusted},
		{path: "server.proxy_protocol", good: []string{"false"}, bad: []string{"true"}},
		{path: "admin.tls.cert_file", good: []string{""}, bad: []string{"c"}, at: "admin.tls"},
		{path: "upstream.url", good: []string{"http://a", "https://[::1]:1/p"}, bad: []string{"", "a:80", "ftp://a", "http://", "http://u:p@a", "http://a:b"}},
		{path: "upstream.timeout", good: []string{"1ms"}, bad: []string{"0s"}},
		{path: "mode", good: []string{"shadow", "canary", "enforce"}, bad: []string{"", "Shadow"}},
		{path: "logging.level", good: []string{"debug", "error"}, bad: []string{"warning"}},
		{path: "logging.format", good: []string{"json", "text", "auto"}, bad: []string{"xml"}},
		{path: "logging.max_size_mb", good: []string{"0", "1", "1000000"}, bad: []string{"-1", "1000001"}},
		{path: "logging.max_files", good: []string{"1", "1000"}, bad: []string{"0", "1001"}, with: with{"logging.max_size_mb": "1", "logging.file": "/l/a"}},
		{path: "state.data_dir", good: []string{"/d"}, bad: []string{""}},
		{path: "state.max_memory_mb", good: []string{"32", "65536"}, bad: []string{"31", "65537"}},

		{path: "proxy.routes", good: []string{"[{host: \"*\", path_prefix: /, upstream: \"http://a\"}, {host: \"*.a.com\", path_prefix: /, upstream: \"http://a\"}, {host: a.com, path_prefix: /, upstream: \"http://a\", h2c: true}]"}},
		{path: "proxy.routes", bad: []string{"[{host: \"a/b\", path_prefix: /, upstream: \"http://a\"}]", "[{host: \"*.\", path_prefix: /, upstream: \"http://a\"}]", "[{host: \".\", path_prefix: /, upstream: \"http://a\"}]"}, at: "proxy.routes[0].host"},
		{path: "proxy.routes", bad: []string{"[{host: a, path_prefix: x, upstream: \"http://a\"}]"}, at: "proxy.routes[0].path_prefix"},
		{path: "proxy.routes", bad: []string{"[{host: a, path_prefix: /, upstream: a}]"}, at: "proxy.routes[0].upstream"},
		{path: "proxy.routes", bad: []string{"[{host: a, path_prefix: /, upstream: \"https://a\", h2c: true}]"}, at: "proxy.routes[0].h2c"},
		{path: "proxy.routes", bad: []string{"[{host: a, path_prefix: /, upstream: \"http://a\"}, {host: A, path_prefix: /, upstream: \"http://b\"}]", "[{host: a.b, path_prefix: /, upstream: \"http://a\"}, {host: a.b., path_prefix: /, upstream: \"http://b\"}]"}, at: "proxy.routes[1]"},
		{path: "proxy.max_request_body_inspect", good: []string{"0", "16MiB"}, bad: []string{"16777217"}},
		{path: "proxy.response_header_timeout", good: []string{"1ms"}, bad: []string{"0s"}},
		{path: "proxy.idle_conn_timeout", good: []string{"1ms"}, bad: []string{"0s"}},
		{path: "proxy.redirect_http", good: []string{"false"}, bad: []string{"true"}},
		{path: "proxy.redirect_http", good: []string{"true"}, with: tls},
		{path: "inspection.budget", good: []string{"1ns", "10s"}, bad: []string{"0s", "10001ms"}},
		{path: "inspection.fail_mode", good: []string{"open", "closed"}, bad: []string{"", "shut"}},
		{path: "inspection.circuit_breaker.error_threshold", good: []string{"1", "1000000"}, bad: []string{"0", "1000001"}},
		{path: "inspection.circuit_breaker.window", good: []string{"1ms"}, bad: []string{"0s"}},
		{path: "inspection.circuit_breaker.cooldown", good: []string{"1ms"}, bad: []string{"0s"}},

		{path: "tls.min_version", good: []string{"1.2", "1.3"}, bad: []string{"1.1", ""}},
		{path: "tls.certificates", bad: []string{"[{cert_file: c}]", "[{key_file: k}]"}, at: "tls.certificates[0]"},
		{path: "tls.enabled", good: []string{"false"}, bad: []string{"true"}, at: "tls"},
		{path: "tls.listen", good: []string{":443"}, bad: []string{"443", ":8080"}, with: tls},
		{path: "tls.acme.domains", good: []string{"[a.com, b.com]"}, bad: []string{"[]"}, with: acme},
		{path: "tls.acme.domains", bad: []string{"[\"*.a.com\"]", "[\"\"]", "[\"a.com:443\"]"}, with: acme, at: "tls.acme.domains[0]"},
		{path: "tls.acme.cache_dir", good: []string{"/c"}, bad: []string{""}, with: acme},
		{path: "tls.acme.http_listen", good: []string{":80"}, bad: []string{"80", ":8080"}, with: acme},

		{path: "identity.ja4_header", good: []string{"", "X-JA4-9"}, bad: []string{"X_JA4", "X JA4", "É"}, with: trusted},
		{path: "identity.ja4_header", bad: []string{"X-JA4"}},
		{path: "identity.forwarded_headers", good: []string{"[forwarded, x_forwarded_for]"}, bad: []string{"[]"}},
		{path: "identity.forwarded_headers", bad: []string{"[forwarded, forwarded]", "[forwarded, via]"}, at: "identity.forwarded_headers[1]"},
		{path: "identity.correlation.salt_rotation", good: []string{"1h"}, bad: []string{"59m59s"}},
		{path: "identity.correlation.common_threshold", good: []string{"0", "1000"}, bad: []string{"-1", "1001"}},
		{path: "identity.correlation.common_window", good: []string{"1s"}, bad: []string{"0s"}},
		{path: "identity.correlation.max_keys", good: []string{"1000", "10000000"}, bad: []string{"999", "10000001"}},
		{path: "identity.refresh_interval", good: []string{"1s"}, bad: []string{"999ms"}},

		{path: "scoring.keys", good: []string{"[ip, ja4, correlation, session, prefix, asn]"}, bad: []string{"[]"}},
		{path: "scoring.keys", bad: []string{"[ip, ip]", "[ip, mac]"}, at: "scoring.keys[1]"},
		{path: "scoring.keys", good: []string{"[]"}, with: with{"scoring.enabled": "false"}},
		{path: "scoring.windows.short", good: []string{"60s"}, bad: []string{"61s"}},
		{path: "scoring.windows.long", good: []string{"30m"}, bad: []string{"31m"}},
		{path: "scoring.max_entries", good: []string{"1000", "10000000"}, bad: []string{"999", "10000001"}},
		{path: "scoring.queue_size", good: []string{"64", "1000000"}, bad: []string{"63", "1000001"}},
		{path: "scoring.thresholds.challenge", good: []string{"0.1"}, bad: []string{"0", "100"}, at: "scoring.thresholds"},
		{path: "scoring.thresholds.block", good: []string{"100"}, bad: []string{"100.1", "1"}, at: "scoring.thresholds"},
		{path: "scoring.weights.probe_mutate_retry", good: []string{"0", "100"}, bad: []string{"-1", "100.5"}},
		{path: "scoring.weights.payload_mutation", good: []string{"0", "100"}, bad: []string{"-1", "101"}},
		{path: "scoring.weights.error_feedback", good: []string{"0", "100"}, bad: []string{"-1", "101"}},
		{path: "scoring.weights.enumeration", good: []string{"0", "100"}, bad: []string{"-1", "101"}},
		{path: "scoring.weights.machine_cadence", good: []string{"0", "100"}, bad: []string{"-1", "101"}},
		{path: "scoring.weights.decoy_hit", good: []string{"0", "100"}, bad: []string{"-1", "101"}},
		{path: "scoring.weights.cross_ip", good: []string{"0", "1"}, bad: []string{"-0.1", "1.1"}},
		{path: "scoring.shared_ip.min_sessions", good: []string{"2"}, bad: []string{"1"}, at: "scoring.shared_ip"},
		{path: "scoring.shared_ip.min_user_agents", good: []string{"2"}, bad: []string{"1"}, at: "scoring.shared_ip"},
		{path: "scoring.shared_ip.ip_only_cap", good: []string{"0", "89.9"}, bad: []string{"-1", "90"}, with: with{"scoring.thresholds.block": "90"}},
		{path: "scoring.session_cookie", good: []string{"", "sid"}, bad: []string{"a b", "a;b", "a=b"}},

		{path: "scenarios.max_feed_action", good: actions, bad: []string{"", "ban"}},
		{path: "scenarios.budget", good: []string{"1ns", "100ms"}, bad: []string{"0s", "101ms"}},
		{path: "scenarios.queue_size", good: []string{"64", "1000000"}, bad: []string{"63", "1000001"}},
		{path: "scenarios.max_keys", good: []string{"100", "50000"}, bad: []string{"99", "50001"}},
		{path: "scenarios.overrides", good: []string{"{a: {disabled: true}, b: {decision: {action: log, scope: prefix, duration: 0s}}}"}},
		{path: "scenarios.overrides", bad: []string{"{a: {decision: {action: ban}}}"}, at: "scenarios.overrides.a.decision.action"},
		{path: "scenarios.overrides", bad: []string{"{a: {decision: {scope: asn}}}"}, at: "scenarios.overrides.a.decision.scope"},
		{path: "scenarios.overrides", good: []string{"{a: {decision: {others: none}}}"}, bad: []string{"{a: {decision: {others: log}}}"}, at: "scenarios.overrides.a.decision.others"},
		{path: "scenarios.overrides", bad: []string{"{a: {decision: {duration: -1s}}}"}, at: "scenarios.overrides.a.decision.duration"},

		{path: "deception.decoys", good: []string{"[]", "[{path: /a, match: prefix, response: listing}, {path: /a, match: exact, response: dotenv}]"}},
		{path: "deception.decoys", bad: []string{"[{path: a, match: exact, response: dotenv}]", "[{path: /, match: prefix, response: dotenv}]",
			"[{path: /" + strings.Repeat("a", 512) + ", match: exact, response: dotenv}]"}, at: "deception.decoys[0].path"},
		{path: "deception.decoys", bad: []string{"[{path: /a, match: regex, response: dotenv}]"}, at: "deception.decoys[0].match"},
		{path: "deception.decoys", bad: []string{"[{path: /a, match: exact, response: php}]"}, at: "deception.decoys[0].response"},
		{path: "deception.decoys", bad: []string{"[{path: /a, match: exact, response: dotenv}, {path: /A, match: exact, response: listing}]"}, at: "deception.decoys[1]"},
		{path: "deception.hit_action", good: []string{"log", "tarpit", "block"}, bad: []string{"challenge"}},
		{path: "deception.hit_decision_duration", good: []string{"0s", "720h"}, bad: []string{"-1s", "721h"}},
		{path: "deception.canary_ttl", good: []string{"1h", "2160h"}, bad: []string{"59m", "2161h"}},
		{path: "deception.max_canaries", good: []string{"100", "10000000"}, bad: []string{"99", "10000001"}},
		{path: "tarpit.drip_bytes", good: []string{"1", "4096"}, bad: []string{"0", "4097"}},
		{path: "tarpit.drip_interval", good: []string{"100ms", "60s"}, bad: []string{"99ms", "61s"}},
		{path: "tarpit.max_duration", good: []string{"60s", "1h"}, bad: []string{"59s", "61m"}, with: with{"tarpit.drip_interval": "60s"}},
		{path: "tarpit.max_connections", good: []string{"100000"}, bad: []string{"0", "100001"}},
		{path: "tarpit.max_connections_per_ip", good: []string{"1", "50"}, bad: []string{"0", "51"}, with: with{"tarpit.max_connections": "50"}},
		{path: "tarpit.max_total_buffer_mb", good: []string{"1", "4096"}, bad: []string{"0", "4097"}},
		{path: "responses.jitter_ms", good: []string{"[0, 0]", "[5, 10000]"}, bad: []string{"[]", "[1]", "[-1, 1]", "[2, 1]", "[0, 10001]"}},

		{path: "rollout.canary_percent", good: []string{"0", "100"}, bad: []string{"-1", "101"}},
		{path: "rollout.canary_key", good: []string{"ip", "correlation", "session"}, bad: []string{"ja4"}},
		{path: "rollout.canary_salt_rotation", good: []string{"1h"}, bad: []string{"59m"}},
		{path: "rollout.min_shadow_period", good: []string{"0s"}, bad: []string{"-1s"}},
		{path: "allowlist.cidrs", good: []string{"[10.0.0.1]"}, bad: []string{"[10.0.0]"}, at: "allowlist.cidrs[0]"},
		{path: "allowlist.user_agents", good: []string{"[{match: a, cidrs: [10.0.0.0/8]}]"}},
		{path: "allowlist.user_agents", bad: []string{"[{match: \"\", cidrs: [10.0.0.0/8]}]", "[{match: " + strings.Repeat("a", 257) + ", cidrs: [10.0.0.0/8]}]"}, at: "allowlist.user_agents[0].match"},
		{path: "allowlist.user_agents", bad: []string{"[{match: a}]"}, at: "allowlist.user_agents[0].cidrs"},
		{path: "allowlist.user_agents", bad: []string{"[{match: a, cidrs: [x]}]"}, at: "allowlist.user_agents[0].cidrs[0]"},
		{path: "allowlist.paths", good: []string{"[/a]"}, bad: []string{"[a]"}, at: "allowlist.paths[0]"},
		{path: "allowlist.verified_bots.providers", good: []string{"[google, bing, apple, duckduckgo, yandex, baidu]"}, bad: []string{"[ask]"}, at: "allowlist.verified_bots.providers[0]"},
		{path: "allowlist.verified_bots.cache_ttl", good: []string{"1m"}, bad: []string{"59s"}},
		{path: "allowlist.verified_bots.dns_timeout", good: []string{"100ms", "10s"}, bad: []string{"99ms", "11s"}},
		{path: "allowlist.web_bot_auth.trusted_directories", good: []string{"[\"https://a.org\", \"https://b.org\"]"}, bad: []string{"[]"}, with: signed},
		{path: "allowlist.web_bot_auth.trusted_directories", bad: []string{"[\"https://a.org\", \"https://A.org:443/x\"]", "[\"https://a.org\", \"http://b.org\"]"}, with: signed, at: "allowlist.web_bot_auth.trusted_directories[1]"},
		{path: "allowlist.web_bot_auth.authorities", bad: []string{"[\"a:443\"]", "[\"*.com\"]", "[\"a..b\"]"}, with: signed, at: "allowlist.web_bot_auth.authorities[0]"},
		{path: "allowlist.web_bot_auth.max_validity", good: []string{"1m", "168h"}, bad: []string{"59s", "169h"}},
		{path: "rollback.window", good: []string{"10s"}, bad: []string{"9s"}},
		{path: "rollback.max_block_rate", good: []string{"0.001", "1"}, bad: []string{"0", "1.1"}},
		{path: "rollback.max_block_rate_multiplier", good: []string{"1"}, bad: []string{"0.9"}},
		{path: "rollback.min_requests", good: []string{"1"}, bad: []string{"0"}},
		{path: "rollback.cooldown", good: []string{"0s"}, bad: []string{"-1s"}},
		{path: "rollback.scenario_share", good: []string{"0.01", "1"}, bad: []string{"0", "1.1"}},

		{path: "decision_api.stream_keepalive", good: []string{"1s", "5m"}, bad: []string{"999ms", "301s"}},
		{path: "decision_api.max_bouncers", good: []string{"1", "10000"}, bad: []string{"0", "10001"}},
		{path: "decision_api.max_decisions", good: []string{"100", "10000000"}, bad: []string{"99", "10000001"}},
		{path: "decision_api.max_streams", good: []string{"1", "100000"}, bad: []string{"0", "100001"}},
		{path: "challenge.difficulty", good: []string{"8", "24"}, bad: []string{"7", "25"}},
		{path: "challenge.pass_duration", good: []string{"1m", "168h"}, bad: []string{"59s", "169h"}},
		{path: "challenge.cookie_name", good: []string{"__Host-p", strings.Repeat("a", 64)}, bad: []string{"", "a b", "a;", strings.Repeat("a", 65)}},

		{path: "feeds.poll_interval", good: []string{"1m", "168h"}, bad: []string{"59s", "169h"}},
		{path: "feeds.jitter", good: []string{"0", "0.5"}, bad: []string{"-0.1", "0.6"}},
		{path: "feeds.max_bundle_mb", good: []string{"1", "1024"}, bad: []string{"0", "1025"}},
		{path: "feeds.max_entries", good: []string{"1", "10000000"}, bad: []string{"0", "10000001"}},
		{path: "feeds.activation", good: []string{"staged", "immediate"}, bad: []string{"later"}},
		{path: "feeds.staging_period", good: []string{"0s"}, bad: []string{"-1s"}},
		{path: "feeds.allow_scenario_actions_above", good: append([]string{""}, actions...), bad: []string{"ban"}},
		{path: "feeds.indicator_action", good: actions, bad: []string{"", "ban"}},
		{path: "feeds.asn_action", good: actions, bad: []string{"", "ban"}},
		{path: "feeds.ja4_weight", good: []string{"0", "50"}, bad: []string{"-1", "51"}},
		{path: "feeds.expired_grace", good: []string{"0s"}, bad: []string{"-1s"}},
		{path: "feeds.revoked_keys", good: []string{"[\"0123456789abcdef\"]"}, bad: []string{"[\"0123456789ABCDEF\"]", "[\"" + key + "\"]"}, at: "feeds.revoked_keys[0]"},
		{path: "feeds.sources", good: []string{source(""), source(", subscribe: [ipv4, ipv6, asns, ja4, correlation, scenarios]"), "[{name: a, path: /in, trusted_keys: [\"" + key + "\"]}]"}},
		{path: "feeds.sources", bad: []string{strings.Replace(source(""), "name: a", "name: A", 1), strings.Replace(source(""), "name: a", "name: ../a", 1)}, at: "feeds.sources[0].name"},
		{path: "feeds.sources", bad: []string{source(", path: /in"), "[{name: a, trusted_keys: [\"" + key + "\"]}]"}, at: "feeds.sources[0]"},
		{path: "feeds.sources", bad: []string{strings.Replace(source(""), "https:", "http:", 1), strings.Replace(source(""), "f.example.org", "%zz", 1), strings.Replace(source(""), "f.example.org/i.json", "", 1)}, with: feeds, at: "feeds.sources[0].url"},
		{path: "feeds.sources", bad: []string{strings.Replace(source(""), key, "", 1), strings.Replace(source(""), key, "ed25519:AAAA", 1), strings.Replace(source(""), "ed25519:", "", 1)}, with: feeds, at: "feeds.sources[0].trusted_keys[0]"},
		{path: "feeds.sources", good: []string{strings.Replace(source(""), key, "ed25519:BASE64PUBLICKEY", 1)}, bad: []string{strings.Replace(source(""), key, "x", 1)}, at: "feeds.sources[0].trusted_keys[0]"},
		{path: "feeds.sources", bad: []string{"[{name: a, path: /in}]"}, at: "feeds.sources[0].trusted_keys"},
		{path: "feeds.sources", bad: []string{source(", subscribe: [ipv5]")}, at: "feeds.sources[0].subscribe[0]"},
		{path: "feeds.sources", bad: []string{strings.TrimSuffix(source(""), "]") + ", " + strings.TrimPrefix(source(""), "[")}, at: "feeds.sources[1].name"},

		{path: "collab.community_feed.action", good: actions, bad: []string{"", "ban"}},
		{path: "collab.max_queue", good: []string{"1", "1000000"}, bad: []string{"0", "1000001"}},
		{path: "collab.batch_interval", good: []string{"1m", "24h"}, bad: []string{"59s", "25h"}},
		{path: "collab.privacy.min_report_delay", good: []string{"0s", "24h"}, bad: []string{"-1s", "25h"}},
		{path: "collab.privacy.drop_query_strings", bad: []string{"false"}, at: "collab.privacy"},
		{path: "collab.privacy.hash_session_keys", bad: []string{"false"}, at: "collab.privacy"},
		{path: "collab.min_score", good: []string{"0", "100"}, bad: []string{"-1", "101"}},
		{path: "collab.endpoint", good: []string{"https://c.example.org/v1"}, bad: []string{"", "http://c.example.org", "https://"}, with: collab},
		{path: "collab.community_feed.url", good: []string{"https://c.example.org/i"}, bad: []string{"", "http://c.example.org"}, with: community},
		{path: "collab.community_feed.trusted_keys", bad: []string{"[]"}, with: community},
		{path: "collab.community_feed.trusted_keys", bad: []string{"[\"ed25519:x\"]"}, with: community, at: "collab.community_feed.trusted_keys[0]"},
		{path: "feeds.sources", good: []string{source("")}, bad: []string{strings.Replace(source(""), "name: a", "name: community", 1)}, with: collab},

		{path: "observability.metrics.listen", good: []string{"", "127.0.0.1:9"}, bad: []string{"9"}},
		{path: "observability.metrics.listen", bad: []string{":9", "10.0.0.1:9"}, at: "observability.metrics.bearer_token_file"},
		{path: "observability.metrics.listen", good: []string{":9"}, with: with{"observability.metrics.bearer_token_file": "/t"}},
		{path: "observability.tracing.exporter", good: []string{"otlp", "otlphttp"}, bad: []string{"zipkin"}},
		{path: "observability.tracing.sample_ratio", good: []string{"0", "1"}, bad: []string{"-0.1", "1.1"}},
		{path: "observability.tracing.endpoint", good: []string{"o.example.org:4317"}, bad: []string{"o.example.org", ""}, with: with{"observability.tracing.enabled": "true"}},
		{path: "observability.tracing.endpoint", good: []string{"127.0.0.1:1"}, bad: []string{"10.0.0.1:1"}, with: with{"observability.tracing.enabled": "true", "observability.tracing.insecure": "true"}, at: "observability.tracing.insecure"},
		{path: "observability.decisions_log.format", good: []string{"json", "ecs", "cef"}, bad: []string{"leef"}},
		{path: "observability.decisions_log.buffer", good: []string{"1", "1000000"}, bad: []string{"0", "1000001"}},
		{path: "observability.decisions_log.max_size_mb", good: []string{"0", "1000000"}, bad: []string{"-1", "1000001"}},
		{path: "observability.decisions_log.max_files", good: []string{"1", "1000"}, bad: []string{"0", "1001"}, with: with{"observability.decisions_log.max_size_mb": "1"}},
		{path: "observability.decisions_log.file", good: []string{"/l/b"}, bad: []string{"/l/a", "/l/../l/a"},
			with: with{"logging.file": "/l/a", "logging.max_size_mb": "1", "observability.decisions_log.enabled": "true"}},
		{path: "observability.decisions_log.file", good: []string{"/l/a"},
			with: with{"logging.file": "/l/a", "observability.decisions_log.enabled": "true"}},
		{path: "observability.decisions_log.syslog.network", good: []string{"tcp", "udp"}, bad: []string{"unix"}, with: syslog},
		{path: "observability.decisions_log.syslog.tls", good: []string{"true"}, with: syslog},
		{path: "observability.decisions_log.syslog.network", bad: []string{"udp"}, with: with{"observability.decisions_log.syslog.enabled": "true",
			"observability.decisions_log.syslog.address": "a:1", "observability.decisions_log.syslog.tls": "true"}, at: "observability.decisions_log.syslog.tls"},
		{path: "observability.decisions_log.syslog.address", bad: []string{"", "a"}, with: syslog},
		{path: "observability.alerts.webhooks", good: []string{"[{name: a, url: \"https://h.org/x\", format: slack, min_severity: low}, {name: b, url_file: /u}]"}},
		{path: "observability.alerts.webhooks", bad: []string{"[{url: \"https://h.org/x\"}]"}, at: "observability.alerts.webhooks[0].name"},
		{path: "observability.alerts.webhooks", bad: []string{"[{name: a, url_file: /u}, {name: a, url_file: /u}]"}, at: "observability.alerts.webhooks[1].name"},
		{path: "observability.alerts.webhooks", bad: []string{"[{name: a}]", "[{name: a, url: \"https://h.org\", url_file: /u}]"}, at: "observability.alerts.webhooks[0]"},
		{path: "observability.alerts.webhooks", bad: []string{"[{name: a, url: \"http://h.org\"}]", "[{name: a, url: \"https://\"}]"}, at: "observability.alerts.webhooks[0].url"},
		{path: "observability.alerts.webhooks", good: []string{"[{name: a, url: \"https://H.org/x\"}, {name: b, url: \"https://x.s.org\"}]"},
			bad: []string{"[{name: a, url: \"https://s.org\"}]"}, with: with{"observability.alerts.allowed_hosts": "[h.org, \"*.s.org\"]"}, at: "observability.alerts.webhooks[0].url"},
		{path: "observability.alerts.webhooks", bad: []string{"[{name: a, url_file: /u, format: irc}]"}, at: "observability.alerts.webhooks[0].format"},
		{path: "observability.alerts.webhooks", bad: []string{"[{name: a, url_file: /u, min_severity: info}]"}, at: "observability.alerts.webhooks[0].min_severity"},
		{path: "observability.alerts.private_hosts", good: []string{"[h.lan, \"*.lan\"]"}, bad: []string{"[\"https://h.lan\"]", "[\"\"]"}},
		{path: "observability.alerts.repeat_interval", good: []string{"1m"}, bad: []string{"59s"}},
		{path: "observability.alerts.rules.campaign_detected.window", good: []string{"1m"}, bad: []string{"59s"}, at: "observability.alerts.rules.campaign_detected"},
		{path: "observability.alerts.rules.campaign_detected.min_decisions", good: []string{"1"}, bad: []string{"0"}, at: "observability.alerts.rules.campaign_detected"},
		{path: "observability.alerts.rules.campaign_detected.min_distinct_clients", good: []string{"1"}, bad: []string{"0"}, at: "observability.alerts.rules.campaign_detected"},
	} {
		load := func(value string) Errors {
			set := with{c.path: value}
			for k, v := range c.with {
				if k != c.path {
					set[k] = v
				}
			}
			_, err := Load("", nil, maps.Clone(set))
			if err == nil {
				return nil
			}
			return fieldErrors(t, err)
		}
		at := c.at
		if at == "" {
			at = c.path
		}
		for _, v := range c.good {
			if errs := load(v); len(errs) > 0 {
				t.Errorf("%s: %.80q refused: %v", c.path, v, errs)
			}
		}
		for _, v := range c.bad {
			if errs := load(v); !hasPath(errs, at) {
				t.Errorf("%s: %.80q: no error at %s: %v", c.path, v, at, errs)
			}
		}
	}
}
