package config

import (
	"strings"
	"testing"
)

func TestWarnings(t *testing.T) {
	for settings, want := range map[string]string{
		"server: {trusted_proxies: [\"10.0.0.0/8\", \"0.0.0.0/0\"]}": "server.trusted_proxies has 0.0.0.0/0",
		"server: {trusted_proxies: [\"::/0\"]}":                      "server.trusted_proxies has ::/0",
		"allowlist: {cidrs: [\"0.0.0.0/0\"]}":                        "allowlist.cidrs has 0.0.0.0/0",
		"allowlist: {paths: [/]}":                                    "allowlist.paths has \"/\"",
		"server: {trusted_proxies: [\"10.0.0.0/8\"]}\nallowlist: {paths: [/status/], cidrs: [\"203.0.113.9\"]}": "",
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
