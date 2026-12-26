//go:build !windows

package cli

import (
	"strings"
	"testing"
)

func TestBouncersAddListDelete(t *testing.T) {
	cfg, _ := rolloutConfig(t)
	code, key, errOut := run("--config", cfg, "bouncers", "add", "fw1")
	if code != 0 || !strings.HasPrefix(strings.TrimSpace(key), "bdk_") || !strings.Contains(errOut, "cannot be shown again") {
		t.Fatalf("add: %d %q %q", code, key, errOut)
	}
	if code, _, _ = run("--config", cfg, "bouncers", "add", "fw1"); code != ExitValidation {
		t.Fatalf("duplicate: %d", code)
	}
	if code, _, _ = run("--config", cfg, "bouncers", "add", "bad name"); code != ExitValidation {
		t.Fatalf("bad name: %d", code)
	}
	code, out, _ := run("--config", cfg, "bouncers", "list")
	if code != 0 || !strings.Contains(out, "fw1") || strings.Contains(out, strings.TrimSpace(key)) {
		t.Fatalf("list must show the name but never the key: %d %q", code, out)
	}
	if code, out, _ = run("--config", cfg, "bouncers", "delete", "fw1"); code != 0 || !strings.Contains(out, "revoked") {
		t.Fatalf("delete: %d %q", code, out)
	}
	if code, _, _ = run("--config", cfg, "bouncers", "delete", "fw1"); code != ExitValidation {
		t.Fatalf("delete missing: %d", code)
	}
}
