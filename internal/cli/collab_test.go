//go:build !windows

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/collab"
	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/proxy"
)

func TestCollabStatusAndPreview(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	cfgPath := filepath.Join(dir, "bindii.yaml")
	yaml := "state:\n  data_dir: " + data + "\ncollab:\n  enabled: true\n  endpoint: https://collab.example.org/v1\n  share_signals: true\n  receive_community_feed: false\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	// No node key yet: status says so and nothing is created.
	code, out, errOut := run("--config", cfgPath, "collab", "status")
	if code != 0 || !strings.Contains(out, "no node key yet") {
		t.Fatalf("status without key: %d %q %q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(data, "collab", "node.key")); err == nil {
		t.Fatal("status created a node key")
	}
	if code, out, _ = run("--config", cfgPath, "collab", "preview"); code != 0 || !strings.Contains(out, `"signals": []`) {
		t.Fatalf("empty preview: %d %q", code, out)
	}

	// The daemon creates the key and queues a signal.
	cfg := config.Defaults()
	cfg.State.DataDir = data
	cfg.Collab = config.Collab{Enabled: true, ShareSignals: true, Endpoint: "https://collab.example.org/v1",
		Privacy: config.CollabPrivacy{TruncatePaths: true, MinReportDelay: config.Duration(5 * time.Minute)}}
	c, err := collab.NewClient(proxy.CollabOptions(&cfg, "test", nil))
	if err != nil {
		t.Fatal(err)
	}
	c.Report(collab.Observation{IP: "203.0.113.7", Path: "/x?token=secret-value", Corr: "local-corr", Evidence: collab.EvidenceDecoyHit, ObservedAt: time.Now()})
	c.Close()
	key, _ := os.ReadFile(filepath.Join(data, "collab", "node.key"))

	code, out, _ = run("--config", cfgPath, "collab", "status")
	if code != 0 || !strings.Contains(out, c.NodeID()) || !strings.Contains(out, "queued:       1") {
		t.Fatalf("status: %d %q", code, out)
	}
	// Inside the report delay the default preview is empty; --all shows it.
	if code, out, _ = run("--config", cfgPath, "collab", "preview"); code != 0 || strings.Contains(out, "203.0.113.7") {
		t.Fatalf("preview ignored the report delay: %q", out)
	}
	code, out, _ = run("--config", cfgPath, "collab", "preview", "--all")
	var b collab.Batch
	if code != 0 || json.Unmarshal([]byte(out), &b) != nil || len(b.Signals) != 1 || b.Signals[0].IP != "203.0.113.7" {
		t.Fatalf("preview --all: %d %q", code, out)
	}
	for _, s := range []string{"secret-value", "token=", "local-corr", strings.TrimSpace(string(key))} {
		if strings.Contains(out, s) {
			t.Fatalf("preview leaked %q", s)
		}
	}
	code, out, _ = run("--config", cfgPath, "collab", "status", "--json")
	if code != 0 || strings.Contains(out, strings.TrimSpace(string(key))) || !strings.Contains(out, `"node_key": true`) {
		t.Fatalf("status --json: %q", out)
	}
}
