//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFeedsPublishingTools(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "feed.key")
	code, pub, errOut := run("feeds", "keygen", "--out", key)
	pub = strings.TrimSpace(pub)
	if code != 0 || !strings.HasPrefix(pub, "ed25519:") || strings.Contains(pub, "PRIVATE") {
		t.Fatalf("keygen: %d %q %q", code, pub, errOut)
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v", st.Mode().Perm())
	}
	src := filepath.Join(dir, "src")
	_ = os.MkdirAll(filepath.Join(src, "indicators"), 0o755)
	_ = os.MkdirAll(filepath.Join(src, "scenarios"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "indicators", "ipv4.txt"), []byte("203.0.113.7\n"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "scenarios", "probe.yaml"), []byte(`name: community/probe
type: trigger
version: 1
filter: evt.Path == "/wp-login.php"
groupby: evt.Client.IP
decision: {action: tarpit, duration: 1h}
`), 0o644)
	out := filepath.Join(dir, "community-1.bundle.tar.zst")
	// Unsigned build, then sign.
	if code, o, e := run("feeds", "build", src, "--feed", "community", "--version", "1.0.0", "--out", out); code != 0 {
		t.Fatalf("build: %d %q %q", code, o, e)
	}
	if code, _, e := run("feeds", "verify", out, "--key", pub); code == 0 {
		t.Fatalf("unsigned bundle verified: %q", e)
	}
	if code, o, e := run("feeds", "sign", out, "--key", key); code != 0 {
		t.Fatalf("sign: %d %q %q", code, o, e)
	}
	if code, o, e := run("feeds", "verify", out, "--key", pub); code != 0 || !strings.Contains(o, "version 1.0.0") {
		t.Fatalf("verify: %d %q %q", code, o, e)
	}
	// Invalid content is refused at build time.
	_ = os.WriteFile(filepath.Join(src, "indicators", "ipv4.txt"), []byte("10.0.0.0/8\n"), 0o644)
	if code, _, e := run("feeds", "build", src, "--feed", "community", "--version", "1.0.1", "--key", key, "--out", filepath.Join(dir, "b.tar.zst")); code != ExitValidation || !strings.Contains(e, "broader") {
		t.Fatalf("broad CIDR build: %d %q", code, e)
	}
	// Index.
	if code, o, e := run("feeds", "index", out, "--key", key, "--out", filepath.Join(dir, "index.json")); code != 0 || !strings.Contains(o, "1.0.0") {
		t.Fatalf("index: %d %q %q", code, o, e)
	}
	// Offline load through the daemon's updater with list.
	in := filepath.Join(dir, "incoming")
	_ = os.MkdirAll(in, 0o700)
	b, _ := os.ReadFile(out)
	_ = os.WriteFile(filepath.Join(in, "community-1.bundle.tar.zst"), b, 0o600)
	cfg := filepath.Join(dir, "bindii.yaml")
	_ = os.WriteFile(cfg, []byte("state:\n  data_dir: "+filepath.Join(dir, "data")+"\nfeeds:\n  activation: immediate\n  sources:\n    - name: community\n      path: "+in+"\n      trusted_keys: [\""+pub+"\"]\n"), 0o600)
	if code, o, e := run("--config", cfg, "feeds", "update"); code != 0 || !strings.Contains(o, "community: 1.0.0 (active)") {
		t.Fatalf("update: %d %q %q", code, o, e)
	}
	if code, o, _ := run("--config", cfg, "feeds", "list"); code != 0 || !strings.Contains(o, "1.0.0") {
		t.Fatalf("list: %d %q", code, o)
	}
	if code, o, _ := run("--config", cfg, "feeds", "rollback", "community"); code != 0 || !strings.Contains(o, "deactivated") {
		t.Fatalf("rollback: %d %q", code, o)
	}
}
