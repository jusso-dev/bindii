//go:build !windows

package cli

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/rollout"
)

func rolloutConfig(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	cfg := filepath.Join(dir, "bindii.yaml")
	if err := os.WriteFile(cfg, []byte("mode: enforce\nstate:\n  data_dir: "+data+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, data
}

func TestRolloutStatusAndResume(t *testing.T) {
	cfg, data := rolloutConfig(t)
	code, out, _ := run("--config", cfg, "rollout", "status")
	if code != 0 || !strings.Contains(out, "none saved yet") {
		t.Fatalf("status without state: %d %q", code, out)
	}
	if code, out, _ = run("--config", cfg, "rollout", "resume"); code != 0 || !strings.Contains(out, "not active") {
		t.Fatalf("resume when not tripped: %d %q", code, out)
	}
	if err := rollout.SaveState(data, rollout.Persisted{Mode: "enforce", UpdatedAt: time.Now(),
		Breaker: rollout.State{Tripped: true, TrippedAt: time.Now(), Reason: "spike"}}); err != nil {
		t.Fatal(err)
	}
	if code, out, _ = run("--config", cfg, "rollout", "status"); code != 0 || !strings.Contains(out, "ACTIVE") || !strings.Contains(out, "spike") {
		t.Fatalf("status tripped: %d %q", code, out)
	}
	// Simulate the daemon confirming the resume.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			if rollout.TakeResume(data) {
				_ = rollout.SaveState(data, rollout.Persisted{Mode: "enforce", UpdatedAt: time.Now()})
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	code, out, errOut := run("--config", cfg, "rollout", "resume", "--wait", "5s")
	<-done
	if code != 0 || !strings.Contains(out, "resumed") {
		t.Fatalf("resume: %d %q %q", code, out, errOut)
	}
}

func TestRolloutReport(t *testing.T) {
	cfg, data := rolloutConfig(t)
	if code, _, _ := run("--config", cfg, "rollout", "report"); code != ExitUnreachable {
		t.Fatalf("report without data: exit %d", code)
	}
	r := rollout.NewReporter(time.Now().Add(-time.Hour))
	r.Request()
	r.Record(rollout.Observation{Time: time.Now(), IP: netip.MustParseAddr("203.0.113.1"), Action: "block", Scenario: "bindii/x", Outcome: "shadow", Path: "/admin"})
	if err := r.Save(data, time.Now()); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run("--config", cfg, "rollout", "report")
	if code != 0 || !strings.Contains(out, "bindii/x") || !strings.Contains(out, "203.0.113.1") {
		t.Fatalf("report: %d %q", code, out)
	}
	if code, out, _ = run("--config", cfg, "rollout", "report", "--json"); code != 0 || !strings.Contains(out, `"would_enforce": 1`) {
		t.Fatalf("report json: %d %q", code, out)
	}
}
