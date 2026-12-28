package config

import (
	"strings"
	"testing"
)

func TestWarnings(t *testing.T) {
	for settings, want := range map[string]string{
		"server: {trusted_proxies: [\"10.0.0.0/8\", \"0.0.0.0/0\"]}":      "server.trusted_proxies has 0.0.0.0/0",
		"server: {trusted_proxies: [\"::/0\"]}":                           "server.trusted_proxies has ::/0",
		"allowlist: {cidrs: [\"0.0.0.0/0\"]}":                             "allowlist.cidrs has 0.0.0.0/0",
		"logging: {max_size_mb: 5}":                                       "logging.max_size_mb does nothing",
		"observability: {decisions_log: {enabled: true, max_size_mb: 5}}": "observability.decisions_log.max_size_mb does nothing",
		"logging: {max_size_mb: 5, file: /x/y}":                           "",
		"allowlist: {paths: [/]}":                                         "allowlist.paths has \"/\"",
		"server: {trusted_proxies: [\"10.0.0.0/8\"]}\nallowlist: {paths: [/status/], cidrs: [\"203.0.113.9\"]}": "",
		"mode: canary\nrollout: {canary_percent: 0}":                                                            "rollout.canary_percent is 0",
		"mode: canary\nrollout: {canary_percent: 1}":                                                            "",
		"mode: enforce\nrollout: {canary_percent: 0}":                                                           "",
		"scoring: {enabled: false}\nscenarios: {enabled: false}\ndeception: {enabled: false}":                   "scoring, scenarios and deception are all off",
		"scoring: {enabled: false}\nscenarios: {enabled: false}":                                                "",
	} {
		snap, err := Load(writeFile(t, t.TempDir(), "c.yaml", settings), nil, map[string]string{"upstream.url": "http://app:80"})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(snap.Warnings, "\n"); (want == "") != (got == "") || !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q, want %q", settings, got, want)
		}
	}
}
