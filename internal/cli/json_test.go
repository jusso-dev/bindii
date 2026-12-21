//go:build !windows

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// jsonExempt lists leaf commands whose output is not data: the daemon,
// shell completion scripts and the interactive terminal dashboard.
var jsonExempt = map[string]bool{"bindii serve": true, "bindii completion": true}

// mayFail lists cases that cannot succeed in the test environment (no
// feed source is configured, no report saved yet); their success output
// is covered by other tests (feeds_test.go, rollout_test.go) and their
// failure must still not print anything but JSON.
var mayFail = map[string]bool{"bindii feeds rollback": true, "bindii rollout report": true}

// TestEveryCommandHonoursJSON runs every leaf command with -o json and
// checks the output is JSON (or empty when the command fails before
// producing a result). New commands must be added here or to jsonExempt.
func TestEveryCommandHonoursJSON(t *testing.T) {
	cfg, _, _, data := startDaemon(t)
	dir := t.TempDir()
	key := filepath.Join(dir, "feed.key")
	src := filepath.Join(dir, "src")
	_ = os.MkdirAll(filepath.Join(src, "indicators"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "indicators", "ipv4.txt"), []byte("203.0.113.7\n"), 0o600)
	bundle := filepath.Join(dir, "f.bundle.tar.zst")
	sc := filepath.Join(dir, "s.yaml")
	_ = os.WriteFile(sc, []byte("name: t/notfound\ntype: counter\nversion: 1\nfilter: 'evt.Status == 404'\nwindow: 1m\nthreshold: 2\ndecision: {action: log}\n"), 0o600)
	evs := filepath.Join(dir, "e.jsonl")
	_ = os.WriteFile(evs, []byte(`{"time":"2026-12-21T00:00:00Z","ip":"192.0.2.1","path":"/a","status":404}
{"time":"2026-12-21T00:00:01Z","ip":"192.0.2.1","path":"/b","status":404}
`), 0o600)
	_ = data

	cases := map[string][]string{
		"bindii version":               {"version"},
		"bindii config validate":       {"config", "validate"},
		"bindii status":                {"status"},
		"bindii healthcheck":           {"healthcheck"},
		"bindii decisions add":         {"decisions", "add", "--scope", "ip", "--value", "203.0.113.50", "--action", "log"},
		"bindii decisions list":        {"decisions", "list", "--include-expired"},
		"bindii decisions inspect":     {"decisions", "inspect", "203.0.113.50"},
		"bindii decisions delete":      {"decisions", "delete", "--scope", "ip", "--value", "203.0.113.50"},
		"bindii scenarios list":        {"scenarios", "list"},
		"bindii scenarios validate":    {"scenarios", "validate", sc},
		"bindii scenarios test":        {"scenarios", "test", "--file", sc, "t/notfound", evs},
		"bindii scenarios reload":      {"scenarios", "reload"},
		"bindii feeds keygen":          {"feeds", "keygen", "--out", key},
		"bindii feeds build":           {"feeds", "build", src, "--feed", "t", "--version", "1.0.0", "--key", key, "--out", bundle},
		"bindii feeds sign":            {"feeds", "sign", bundle, "--key", key},
		"bindii feeds verify":          {"feeds", "verify", bundle, "--key", "PUB"},
		"bindii feeds index":           {"feeds", "index", bundle, "--key", key, "--out", filepath.Join(dir, "index.json")},
		"bindii feeds list":            {"feeds", "list"},
		"bindii feeds update":          {"feeds", "update"},
		"bindii feeds rollback":        {"feeds", "rollback", "nosuch"},
		"bindii feeds allow-downgrade": {"feeds", "allow-downgrade", "nosuch", "1.0.0"},
		"bindii tarpit stats":          {"tarpit", "stats"},
		"bindii decoys list":           {"decoys", "list"},
		"bindii rollout status":        {"rollout", "status"},
		"bindii rollout report":        {"rollout", "report"},
		"bindii rollout resume":        {"rollout", "resume"},
		"bindii bouncers add":          {"bouncers", "add", "jsontest"},
		"bindii bouncers list":         {"bouncers", "list"},
		"bindii bouncers delete":       {"bouncers", "delete", "jsontest"},
		"bindii allowlist list":        {"allowlist", "list"},
		"bindii allowlist check":       {"allowlist", "check", "198.51.100.1"},
		"bindii collab status":         {"collab", "status"},
		"bindii collab preview":        {"collab", "preview"},
		"bindii support bundle":        {"support", "bundle", "--out", filepath.Join(dir, "s.tar.gz")},
		"bindii dashboard":             {"dashboard"},
	}
	var pub string
	var walk func(c *cobra.Command)
	var leaves []string
	walk = func(c *cobra.Command) {
		if !c.HasSubCommands() {
			leaves = append(leaves, c.CommandPath())
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(NewRoot(BuildInfo{}))
	order := []string{"bindii feeds keygen", "bindii feeds build", "bindii feeds sign", "bindii feeds verify", "bindii feeds index"}
	seen := map[string]bool{}
	for _, l := range order {
		seen[l] = true
	}
	for _, l := range leaves {
		if !seen[l] {
			order = append(order, l)
		}
	}
	for _, leaf := range order {
		if jsonExempt[leaf] {
			continue
		}
		args, ok := cases[leaf]
		if !ok {
			t.Errorf("%s: no JSON test case (add one, or exempt it)", leaf)
			continue
		}
		for i, a := range args {
			if a == "PUB" {
				args[i] = pub
			}
		}
		code, out, errOut := run(append([]string{"--config", cfg, "-o", "json"}, args...)...)
		if strings.TrimSpace(out) == "" {
			if code == 0 || !mayFail[leaf] {
				t.Errorf("%s: exit %d with no JSON output (stderr %q)", leaf, code, errOut)
			}
			continue
		}
		var v any
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Errorf("%s (exit %d): output is not JSON: %q (stderr %q)", leaf, code, out, errOut)
		}
		if leaf == "bindii rollout report" {
			// The live window from the daemon always succeeds.
			code, out, errOut := run("--config", cfg, "-o", "json", "rollout", "report", "--since", "1h")
			var top map[string]any
			if code != 0 || json.Unmarshal([]byte(out), &top) != nil {
				t.Errorf("rollout report --since: %d %q %q", code, out, errOut)
			}
		}
		if leaf == "bindii feeds keygen" {
			m, _ := v.(map[string]any)
			pub, _ = m["public_key"].(string)
		}
	}
}
