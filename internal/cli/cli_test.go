//go:build !windows

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary act as the bindii binary for subprocess
// tests.
func TestMain(m *testing.M) {
	if os.Getenv("TEST_BINDII_AS_BINARY") == "1" {
		os.Exit(Execute(BuildInfo{Version: "test"}, os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Execute(BuildInfo{Version: "1.2.3", Commit: "abc", Date: "2026-12-20"}, args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := run("version")
	if code != 0 || !strings.Contains(out, "bindii 1.2.3") || !strings.Contains(out, "commit: abc") || !strings.Contains(out, "go: go") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestConfigValidate(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	bad := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(good, []byte("mode: shadow\n"), 0o600)
	_ = os.WriteFile(bad, []byte("mode: nope\nserver:\n  listen: x\n  wat: 1\n"), 0o600)

	if code, out, _ := run("config", "validate", good); code != 0 || !strings.Contains(out, "valid") {
		t.Fatalf("good: %d %q", code, out)
	}
	code, _, errOut := run("config", "validate", bad)
	if code != ExitValidation {
		t.Fatalf("bad exit %d", code)
	}
	for _, want := range []string{"mode", "server.listen", "server.wat"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("missing %s in %q", want, errOut)
		}
	}
	if code, _, _ := run("config", "validate"); code != ExitValidation {
		t.Fatalf("no file: %d", code)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestServeShutsDownOnSIGTERM(t *testing.T) {
	if testing.Short() {
		t.Skip("subprocess test")
	}
	upstream := freePort(t)
	listen := freePort(t)
	admin := freePort(t)
	cfg := filepath.Join(t.TempDir(), "bindii.yaml")
	body := fmt.Sprintf("server:\n  listen: %q\n  admin_listen: %q\n  shutdown_timeout: 2s\nupstream:\n  url: \"http://%s\"\nstate:\n  data_dir: %q\n", listen, admin, upstream, t.TempDir())
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "serve", "--config", cfg) // #nosec G204 -- test binary
	cmd.Env = append(os.Environ(), "TEST_BINDII_AS_BINARY=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get("http://" + admin + "/healthz") // #nosec G107 -- loopback test
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("serve did not start: %s", stderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	start := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve exited with error: %v\n%s", err, stderr.String())
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("shutdown exceeded timeout")
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("serve did not exit after SIGTERM")
	}
}

func TestServeInvalidConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "bindii.yaml")
	_ = os.WriteFile(cfg, []byte("mode: nope\n"), 0o600)
	if code, _, _ := run("serve", "--config", cfg); code != ExitValidation {
		t.Fatalf("exit %d", code)
	}
}

func TestServeAdminTLSMissingKeyPair(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "bindii.yaml")
	body := "server:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\nadmin:\n  tls:\n    cert_file: /nonexistent/c.pem\n    key_file: /nonexistent/k.pem\nstate:\n  data_dir: " + strconv.Quote(t.TempDir()) + "\n"
	_ = os.WriteFile(cfg, []byte(body), 0o600)
	code, _, errOut := run("serve", "--config", cfg)
	if code != ExitFailure || !strings.Contains(errOut, "admin TLS") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestConfigValidateWithBINDIICONFIG(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "bindii.yaml")
	_ = os.WriteFile(cfg, []byte("mode: shadow\n"), 0o600)
	t.Setenv("BINDII_CONFIG", cfg)
	if code, out, errOut := run("config", "validate"); code != 0 {
		t.Fatalf("exit %d: %s %s", code, out, errOut)
	}
}

// An installed package must not change what the tests see.
func init() { packagedConfig = "/nonexistent/bindii.yaml" }

// Commands must work on the daemon's state directory however it was set, or
// "bouncers add" writes the key to a database the daemon never reads.
func TestCommandsFindTheDaemonsConfiguration(t *testing.T) {
	defer func(p string) { packagedConfig = p }(packagedConfig)
	addsTo := func(dir string) {
		t.Helper()
		if code, _, errOut := run("bouncers", "add", "fw"); code != 0 {
			t.Fatalf("add: %d %s", code, errOut)
		}
		if _, err := os.Stat(filepath.Join(dir, "decisions.db")); err != nil {
			t.Fatalf("the key went elsewhere: %v", err)
		}
	}
	byEnv, byFile := t.TempDir(), t.TempDir()
	t.Run("environment", func(t *testing.T) {
		t.Setenv("BINDII_STATE__DATA_DIR", byEnv)
		addsTo(byEnv)
	})
	packagedConfig = filepath.Join(t.TempDir(), "bindii.yaml")
	if err := os.WriteFile(packagedConfig, []byte("state: {data_dir: "+byFile+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	addsTo(byFile)
	if code, out, errOut := run("config", "validate"); code != 0 || !strings.Contains(out, packagedConfig) {
		t.Fatalf("validate: %d %q %q", code, out, errOut)
	}
	if os.Getuid() == 0 {
		return // root can read everything
	}
	if err := os.Chmod(packagedConfig, 0); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BINDII_STATE__DATA_DIR", t.TempDir())
	if code, _, errOut := run("bouncers", "list"); code != 0 || !strings.Contains(errOut, packagedConfig) {
		t.Fatalf("no word about the unreadable file: %d %q", code, errOut)
	}
}

func TestEmptyListsSayWhatToDo(t *testing.T) {
	t.Setenv("BINDII_STATE__DATA_DIR", t.TempDir())
	for cmd, want := range map[string]string{"bouncers": "bindii bouncers add", "feeds": "feeds.sources"} {
		if code, out, errOut := run(cmd, "list"); code != 0 || !strings.Contains(out, want) || strings.Contains(out, "NAME ") {
			t.Errorf("%s list: %d %q %q", cmd, code, out, errOut)
		}
		if code, out, _ := run(cmd, "list", "--json"); code != 0 || !json.Valid([]byte(out)) {
			t.Errorf("%s list --json: %d %q", cmd, code, out)
		}
	}
}

// The daemon keeps running when its file is broken by an edit or may not be
// read, and the commands an operator then needs must reach it.
func TestCommandsWorkWhileTheConfigurationIsBroken(t *testing.T) {
	defer func(p string) { packagedConfig = p }(packagedConfig)
	packagedConfig = filepath.Join(t.TempDir(), "bindii.yaml")
	t.Setenv("BINDII_ADMIN__SOCKET", filepath.Join(t.TempDir(), "none.sock"))
	t.Setenv("BINDII_SERVER__ADMIN_LISTEN", "127.0.0.1:1")
	t.Setenv("BINDII_SERVICE_HOST", "10.0.0.1")
	t.Setenv("BINDII_SOMETHING", "else")
	if err := os.WriteFile(packagedConfig, []byte("mode: enforcee\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"status"}, {"decisions", "list"}, {"healthcheck"}} {
		if code, _, errOut := run(args...); code == ExitValidation || !strings.Contains(errOut, "enforcee") {
			t.Errorf("%v: %d %s", args, code, errOut)
		}
	}
	// What would write to the daemon's state must not guess where it is.
	if code, _, _ := run("bouncers", "add", "x"); code != ExitValidation {
		t.Errorf("bouncers add with a broken configuration: %d", code)
	}
	if os.Getuid() == 0 {
		return
	}
	if err := os.Chmod(packagedConfig, 0); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run("serve"); code != ExitValidation || !strings.Contains(errOut, packagedConfig) {
		t.Errorf("serve ignored the configuration it cannot read: %d %s", code, errOut)
	}
}
