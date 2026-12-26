//go:build !windows

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jusso-dev/bindii/internal/admin"
)

// startDaemon runs `bindii serve` as a subprocess with an admin socket and
// returns the config path, socket, admin address and data directory.
func startDaemon(t *testing.T) (cfgPath, sock, adminAddr, data string) {
	t.Helper()
	if testing.Short() {
		t.Skip("subprocess test")
	}
	dir, err := os.MkdirTemp("/tmp", "bdi-") // short path: socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock = filepath.Join(dir, "a.sock")
	data = filepath.Join(dir, "data")
	adminAddr = freePort(t)
	cfgPath = filepath.Join(dir, "bindii.yaml")
	body := fmt.Sprintf(`server:
  listen: %q
  admin_listen: %q
  shutdown_timeout: 2s
upstream:
  url: "http://%s"
state:
  data_dir: %q
admin:
  socket: %q
  ui: true
`, freePort(t), adminAddr, freePort(t), data, sock)
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "serve", "--config", cfgPath) // #nosec G204 -- test binary
	cmd.Env = append(os.Environ(), "TEST_BINDII_AS_BINARY=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			if resp, err := http.Get("http://" + adminAddr + "/healthz"); err == nil { // #nosec G107 -- loopback test
				_ = resp.Body.Close()
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not start: %s", stderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return cfgPath, sock, adminAddr, data
}

func TestCLIAgainstDaemon(t *testing.T) {
	cfg, sock, adminAddr, data := startDaemon(t)

	// status: table and JSON
	code, out, errOut := run("--config", cfg, "status")
	if code != 0 || !strings.Contains(out, "Bindii test") || !strings.Contains(out, "mode shadow") || !strings.Contains(out, "Rollback: inactive") {
		t.Fatalf("status: %d %q %q", code, out, errOut)
	}
	code, out, _ = run("--config", cfg, "-o", "json", "status")
	var st admin.Status
	if code != 0 || json.Unmarshal([]byte(out), &st) != nil || st.Mode != "shadow" {
		t.Fatalf("status json: %d %q", code, out)
	}

	// decisions add, list, inspect, delete (over the socket)
	code, out, errOut = run("--config", cfg, "decisions", "add", "--scope", "ip", "--value", "203.0.113.7", "--action", "block",
		"--duration", "4h", "--reason", "evil\x1b[31mred")
	if code != 0 || !strings.Contains(out, "block ip 203.0.113.7") {
		t.Fatalf("add: %d %q %q", code, out, errOut)
	}
	code, out, _ = run("--config", cfg, "decisions", "list", "--scope", "ip")
	if code != 0 || !strings.Contains(out, "203.0.113.7") || !strings.Contains(out, "manual") {
		t.Fatalf("list: %d %q", code, out)
	}
	code, out, _ = run("--config", cfg, "decisions", "inspect", "203.0.113.7")
	if code != 0 || !strings.Contains(out, "effective: block") || strings.Contains(out, "\x1b") {
		t.Fatalf("inspect: %d %q", code, out)
	}
	code, out, _ = run("--config", cfg, "-o", "json", "decisions", "list")
	var dl admin.DecisionList
	if code != 0 || json.Unmarshal([]byte(out), &dl) != nil || len(dl.Decisions) != 1 {
		t.Fatalf("list json: %d %q", code, out)
	}
	// A list that is cut off says so, and an empty one is a list in JSON too.
	if code, _, _ = run("--config", cfg, "decisions", "add", "--scope", "asn", "--value", "64500", "--action", "log"); code != 0 {
		t.Fatalf("second add: %d", code)
	}
	for limit, more := range map[string]bool{"1": true, "2": false} {
		code, out, errOut = run("--config", cfg, "decisions", "list", "--limit", limit)
		both := strings.Contains(out, "64500") && strings.Contains(out, "203.0.113.7")
		if code != 0 || strings.Contains(errOut, "--limit") != more || both == more {
			t.Fatalf("list --limit %s: %d %q %q", limit, code, out, errOut)
		}
	}
	for _, args := range [][]string{{"feeds", "list"}, {"rollout", "report"}, {"decisions", "list", "--scope", "ja4"}, {"decoys", "list"}} {
		if code, out, errOut = run(append([]string{"--config", cfg, "-o", "json"}, args...)...); code == 0 && strings.Contains(out, "null") {
			t.Errorf("%v: %q", args, out)
		}
	}
	if code, _, _ = run("--config", cfg, "decisions", "add", "--scope", "ip", "--value", "nope", "--action", "block"); code != ExitValidation {
		t.Fatalf("invalid add exit code %d", code)
	}
	code, out, _ = run("--config", cfg, "decisions", "delete", "--scope", "ip", "--value", "203.0.113.7")
	if code != 0 || !strings.Contains(out, "deleted decision") {
		t.Fatalf("delete: %d %q", code, out)
	}

	// The socket's audit trail names the caller.
	raw, _ := os.ReadFile(filepath.Join(data, "admin-audit.log"))
	if !strings.Contains(string(raw), `"op":"decision.add"`) || !strings.Contains(string(raw), `"caller":"socket`) {
		t.Fatalf("audit: %s", raw)
	}

	// Read-only commands
	for _, args := range [][]string{{"tarpit", "stats"}, {"decoys", "list"}, {"allowlist", "list"}, {"allowlist", "check", "198.51.100.1"},
		{"scenarios", "reload"}, {"rollout", "resume"}} {
		if code, out, errOut := run(append([]string{"--config", cfg}, args...)...); code != 0 {
			t.Fatalf("%v: %d %q %q", args, code, out, errOut)
		}
	}

	// TCP fallback with the token when there is no socket.
	if code, out, errOut = run("--config", cfg, "--admin-url", "http://"+adminAddr, "status"); code != 0 || !strings.Contains(out, "mode shadow") {
		t.Fatalf("tcp status: %d %q %q", code, out, errOut)
	}
	resp, err := http.Get("http://" + adminAddr + "/admin/v1/status") // #nosec G107 -- loopback test
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("TCP admin API without a token: %d", resp.StatusCode)
		}
	}
	// A stale socket file falls back to TCP with the token.
	stale := filepath.Join(filepath.Dir(sock), "stale.sock")
	if l, err := net.Listen("unix", stale); err == nil {
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = l.Close()
	}
	staleCfg := filepath.Join(filepath.Dir(sock), "stale.yaml")
	raw2, _ := os.ReadFile(cfg)
	_ = os.WriteFile(staleCfg, []byte(strings.Replace(string(raw2), sock, stale, 1)), 0o600)
	if code, out, errOut = run("--config", staleCfg, "status"); code != 0 || !strings.Contains(out, "mode shadow") {
		t.Fatalf("stale socket did not fall back to TCP: %d %q %q", code, out, errOut)
	}

	// One TUI frame (not a terminal).
	if code, out, errOut = run("--config", cfg, "dashboard", "--tui"); code != 0 || !strings.Contains(out, "Bindii test") {
		t.Fatalf("tui: %d %q %q", code, out, errOut)
	}
	if code, out, _ = run("--config", cfg, "dashboard"); code != 0 || !strings.Contains(out, "/ui/") {
		t.Fatalf("dashboard url: %d %q", code, out)
	}

	// Support bundle is redacted.
	bundle := filepath.Join(t.TempDir(), "support.tar.gz")
	if code, out, errOut = run("--config", cfg, "support", "bundle", "--out", bundle); code != 0 {
		t.Fatalf("support: %d %q %q", code, out, errOut)
	}
	token, _ := os.ReadFile(filepath.Join(data, "admin.token"))
	files := readTarGz(t, bundle)
	if _, ok := files["bindii-support/status.json"]; !ok {
		t.Fatalf("bundle files: %v", keys(files))
	}
	for name, b := range files {
		if bytes.Contains(b, bytes.TrimSpace(token)) {
			t.Fatalf("%s contains the admin token", name)
		}
	}
}

func TestDaemonUnreachableExitCode(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "bindii.yaml")
	body := fmt.Sprintf("server:\n  admin_listen: %q\nstate:\n  data_dir: %q\nadmin:\n  socket: %q\n", freePort(t), dir, filepath.Join(dir, "none.sock"))
	_ = os.WriteFile(cfg, []byte(body), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "admin.token"), []byte("bda_0123456789abcdef0123456789\n"), 0o600)
	if code, _, errOut := run("--config", cfg, "status"); code != ExitUnreachable || !strings.Contains(errOut, "not reachable") {
		t.Fatalf("exit %d %q", code, errOut)
	}
	code, _, errOut := run("--config", cfg, "-o", "json", "status")
	var e struct {
		Error string `json:"error"`
		Code  int    `json:"code"`
	}
	if json.Unmarshal([]byte(errOut), &e) != nil || e.Code != ExitUnreachable || e.Error == "" {
		t.Fatalf("JSON error on stderr: %q", errOut)
	}
	if code != ExitUnreachable {
		t.Fatalf("exit %d", code)
	}
	if code, _, _ := run("--config", cfg, "-o", "yaml", "status"); code != ExitValidation {
		t.Fatalf("bad --output exit %d", code)
	}
	if code, _, _ := run("--config", cfg, "--admin-url", "http://192.0.2.1:9876", "status"); code != ExitValidation {
		t.Fatal("token sent over plain HTTP to a remote address")
	}
}

func TestCompletion(t *testing.T) {
	for _, sh := range []string{"bash", "zsh", "fish"} {
		code, out, _ := run("completion", sh)
		if code != 0 || !strings.Contains(out, "bindii") {
			t.Fatalf("%s: %d", sh, code)
		}
	}
	if code, _, _ := run("completion", "powershell"); code == 0 {
		t.Fatal("unsupported shell accepted")
	}
}

func TestRedactYAML(t *testing.T) {
	in := []byte(`challenge:
  cookie_name: __bindii_pass
rollout:
  canary_key: ip
  canary_salt_rotation: 24h
scoring:
  hash_session_keys: true
upstream:
  url: "https://user:hunter2@app.example/x?api_key=s3cret"
identity:
  correlation:
    secret: "plainsecret"
    secret_file: /etc/bindii/secret
custom:
  token: "abc123"
  api_key: "k1"
`)
	var doc yaml.Node
	if err := yaml.Unmarshal(in, &doc); err != nil {
		t.Fatal(err)
	}
	redactYAML(&doc)
	out, _ := yaml.Marshal(&doc)
	for _, keep := range []string{"__bindii_pass", "canary_key: ip", "24h", "hash_session_keys: true", "/etc/bindii/secret", "app.example/x"} {
		if !strings.Contains(string(out), keep) {
			t.Errorf("over-redacted %q:\n%s", keep, out)
		}
	}
	for _, gone := range []string{"hunter2", "s3cret", "plainsecret", "abc123", "k1"} {
		if strings.Contains(string(out), gone) {
			t.Errorf("secret %q kept:\n%s", gone, out)
		}
	}
}

func TestSafeAndRedact(t *testing.T) {
	if got := safe("a\x1b[2Jb\tc\nd"); strings.ContainsAny(got, "\x1b\t\n") {
		t.Fatalf("safe: %q", got)
	}
	for _, s := range []string{"Bearer abcdefghijklmnop", "bdk_0123456789abcdef", "bda_0123456789abcdef0123",
		"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----", strings.Repeat("ab", 30)} {
		if r := Redact("x " + s + " y"); strings.Contains(r, s) || !strings.Contains(r, "[REDACTED]") {
			t.Fatalf("not redacted: %q -> %q", s, r)
		}
	}
}

func readTarGz(t *testing.T, path string) map[string][]byte {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		out[h.Name] = b
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestBouncerStreamDoesNotBlockShutdown(t *testing.T) {
	dir := t.TempDir()
	adminAddr := freePort(t)
	cfg := filepath.Join(dir, "bindii.yaml")
	body := fmt.Sprintf("server:\n  listen: %q\n  admin_listen: %q\n  shutdown_timeout: 6s\nupstream:\n  url: \"http://%s\"\nstate:\n  data_dir: %q\nadmin:\n  socket: \"\"\n",
		freePort(t), adminAddr, freePort(t), filepath.Join(dir, "data"))
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, key, errOut := run("--config", cfg, "bouncers", "add", "fw")
	i := strings.Index(key, "bdk_")
	if i < 0 {
		t.Fatalf("no key: %q %q", key, errOut)
	}
	key = strings.Fields(key[i:])[0]
	cmd := exec.Command(os.Args[0], "serve", "--config", cfg) // #nosec G204 -- test binary
	cmd.Env = append(os.Environ(), "TEST_BINDII_AS_BINARY=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	var resp *http.Response
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		req, _ := http.NewRequest("GET", "http://"+adminAddr+"/v1/decisions/stream?startup=true", http.NoBody)
		req.Header.Set("Authorization", "Bearer "+key)
		var err error
		if resp, err = http.DefaultClient.Do(req); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve did not start: %s", stderr.String())
		}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream: %s", resp.Status)
	}
	start := time.Now()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	err := cmd.Wait()
	if d := time.Since(start); err != nil || d > 3*time.Second {
		t.Fatalf("with one bouncer connected, stopping took %v and ended with: %v", d.Round(100*time.Millisecond), err)
	}
}
