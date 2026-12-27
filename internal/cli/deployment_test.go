//go:build !windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jusso-dev/bindii/internal/config"
)

func writeForTest(t *testing.T, path, body string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// A mistyped subcommand must not look like success to a script.
func TestMistypedSubcommandExitCode(t *testing.T) {
	for _, args := range [][]string{{"config", "validat", "/nonexistent.yaml"}, {"decisions", "dlete", "42"}, {"rollout", "resum", "-o", "json"}} {
		if code, out, errOut := run(args...); code != ExitValidation || !strings.Contains(errOut, "did you mean") {
			t.Errorf("%v: exit %d, stdout starts %.40q, stderr %s", args, code, out, errOut)
		}
	}
}

// docs/admin.md: exit code 2 covers bad flags.
func TestBadFlagExitCode(t *testing.T) {
	for _, args := range [][]string{{"status", "--nope"}, {"decisions", "list", "--limit", "abc"}, {"decisions", "inspect"}, {"feeds", "sign", "x"}, {"stauts"}} {
		if code, _, errOut := run(args...); code != ExitValidation {
			t.Errorf("%v: exit %d, documented 2 (%s)", args, code, strings.TrimSpace(errOut))
		}
	}
}

// Webhook URLs are credentials: the support bundle must not carry them.
func TestSupportBundleHidesWebhookPath(t *testing.T) {
	dir := t.TempDir()
	secret := "Ab-cD_efGh-ijKLmn_opQR-stUVwx_yz01-2345_6789"
	cfg := writeForTest(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`admin: {socket: ""}
state: {data_dir: %q}
server: {admin_listen: %q}
observability:
  alerts:
    webhooks:
      - {name: ops, url: "https://discord.com/api/webhooks/1122334455667788990/%s"}
`, dir, freePort(t), secret), 0o600)
	bundle := filepath.Join(dir, "s.tar.gz")
	if code, _, errOut := run("--config", cfg, "support", "bundle", "--out", bundle); code != 0 {
		t.Fatalf("bundle: %d %s", code, errOut)
	}
	out, err := exec.Command("tar", "xzOf", bundle, "bindii-support/config.redacted.yaml").Output() // #nosec G204 -- test file
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secret) {
		t.Error("the webhook token is in config.redacted.yaml")
	}
}

// A Kubernetes Secret under the chart's fsGroup is 0440, and the operator
// guide gives 0640 for daemon secrets. Both stop the daemon.
func TestWebhookURLFileModes(t *testing.T) {
	for _, mode := range []os.FileMode{0o440, 0o640} {
		dir := t.TempDir()
		c := config.Defaults()
		c.Server.Listen, c.Server.AdminListen = "127.0.0.1:0", "127.0.0.1:0"
		c.Admin.Socket, c.State.DataDir = "", filepath.Join(dir, "data")
		c.Observability.Alerts.Webhooks = []config.Webhook{{Name: "ops", Format: "slack",
			URLFile: writeForTest(t, filepath.Join(dir, "hook"), "https://hooks.example.com/x\n", mode)}}
		snap, err := config.FromConfig(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := buildComponents(config.NewStatic(snap), slog.New(slog.DiscardHandler), BuildInfo{}); err != nil {
			t.Errorf("mode %#o: daemon does not start: %v", mode, err)
		}
	}
}

// tlsAdminForTest starts the daemon's admin listener on a wildcard address
// with admin TLS and no socket, and returns the config path and cert dir.
func tlsAdminForTest(t *testing.T) (cfg, dir string) {
	t.Helper()
	dir = t.TempDir()
	cp, kp := writeHostCert(t, dir, "bindii-internal.ns.svc")
	_, port, _ := strings.Cut(freePort(t), ":")
	cfg = writeForTest(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`server: {listen: "127.0.0.1:0", admin_listen: ":%s"}
admin: {socket: "", allow_remote: true, tls: {cert_file: %q, key_file: %q}}
state: {data_dir: %q}
`, port, cp, kp, filepath.Join(dir, "data")), 0o600)
	snap, err := config.Load(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	comps, err := buildComponents(config.NewStatic(snap), slog.New(slog.DiscardHandler), BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range comps {
		if sc, ok := c.(*serverComponent); ok && sc.name == "admin" {
			if err := sc.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sc.Stop(context.Background()) })
		}
	}
	return cfg, dir
}

// The probe trusts the certificate file on disk, but the daemon keeps the
// one it loaded at start: a renewal makes a healthy daemon "unreachable".
func TestHealthcheckAfterCertRenewal(t *testing.T) {
	cfg, dir := tlsAdminForTest(t)
	if code, _, errOut := run("--config", cfg, "healthcheck"); code != 0 {
		t.Fatalf("before renewal: %d %s", code, errOut)
	}
	writeHostCert(t, dir, "bindii-internal.ns.svc")
	if code, _, errOut := run("--config", cfg, "healthcheck"); code != 0 {
		t.Errorf("after renewal: exit %d: %s", code, strings.TrimSpace(errOut))
	}
}

// Without a socket the CLI falls back to server.admin_listen, which fails
// for the wildcard address the healthcheck handles.
func TestCLIOverWildcardTLSAdmin(t *testing.T) {
	cfg, _ := tlsAdminForTest(t)
	if code, _, errOut := run("--config", cfg, "status"); code != 0 {
		t.Errorf("status: exit %d: %s", code, strings.TrimSpace(errOut))
	}
}

func TestScenariosListJSONExitCode(t *testing.T) {
	dir := t.TempDir()
	writeForTest(t, filepath.Join(dir, "x.yaml"), "name: broken\ntype: nope\n", 0o600)
	cfg := writeForTest(t, filepath.Join(dir, "c.yml"), fmt.Sprintf("scenarios: {dirs: [%q]}\nstate: {data_dir: %q}\n", dir, dir), 0o600)
	table, _, _ := run("--config", cfg, "scenarios", "list")
	js, _, _ := run("--config", cfg, "-o", "json", "scenarios", "list")
	if table != js {
		t.Errorf("same broken scenario: table exit %d, json exit %d", table, js)
	}
}

// After logrotate renames logging.file, SIGHUP must reopen it.
func TestProcessLogReopenedOnSIGHUP(t *testing.T) {
	dir := t.TempDir()
	logFile, admin := filepath.Join(dir, "bindii.log"), freePort(t)
	cfg := writeForTest(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`server: {listen: %q, admin_listen: %q, shutdown_timeout: 2s}
admin: {socket: ""}
state: {data_dir: %q}
logging: {file: %q}
`, freePort(t), admin, filepath.Join(dir, "data"), logFile), 0o600)
	cmd := exec.Command(os.Args[0], "serve", "--config", cfg) // #nosec G204 -- test binary
	cmd.Env = append(os.Environ(), "TEST_BINDII_AS_BINARY=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() }()
	for i := 0; ; i++ {
		if resp, err := http.Get("http://" + admin + "/healthz"); err == nil { // #nosec G107 -- loopback test
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			break
		}
		if i > 200 {
			t.Fatal("daemon did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := os.Rename(logFile, logFile+".1"); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Process.Signal(syscall.SIGHUP)
	for i := 0; ; i++ {
		if _, err := os.Stat(logFile); err == nil {
			break
		}
		if i > 200 {
			b, _ := os.ReadFile(logFile + ".1")
			t.Fatalf("bindii.log was not reopened; the reload was logged to the rotated file: %v", strings.Contains(string(b), "configuration reloaded"))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// index signs a pointer to a bundle that every subscriber refuses.
func TestFeedsIndexRefusesUnusableBundle(t *testing.T) {
	dir := t.TempDir()
	p := func(s string) string { return filepath.Join(dir, s) }
	for d, body := range map[string]string{"a": "203.0.113.7\n", "b": "203.0.113.7\n203.0.113.8\n", "delta": "203.0.113.8\n"} {
		_ = os.MkdirAll(p(d+"/indicators"), 0o755)
		writeForTest(t, p(d+"/indicators/ipv4.txt"), body, 0o600)
	}
	must := func(args ...string) {
		t.Helper()
		if code, _, errOut := run(args...); code != 0 {
			t.Fatalf("%v: %d %s", args, code, errOut)
		}
	}
	must("feeds", "keygen", "--out", p("k"))
	must("feeds", "build", p("b"), "--feed", "t", "--version", "1.0.1", "--out", p("unsigned"))
	must("feeds", "build", p("delta"), "--feed", "t", "--version", "1.0.1", "--base", "1.0.0", "--base-dir", p("a"), "--full", p("b"), "--key", p("k"), "--out", p("d"))
	for _, b := range []string{"unsigned", "d"} {
		if code, out, _ := run("feeds", "index", p(b), "--key", p("k"), "--out", p("index.json")); code == 0 {
			t.Errorf("index accepted %q as the full bundle: %s", b, strings.TrimSpace(out))
		}
	}
}

func helmForTest(t *testing.T, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	out, err := exec.Command("helm", append([]string{"template", "t", "../../deploy/helm/bindii"}, args...)...).Output() // #nosec G204 -- fixed command
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestChartBouncerManifestIsStrictYAML(t *testing.T) {
	out := helmForTest(t, "--set", "proxy.enabled=false,nftBouncer.enabled=true,nftBouncer.keySecret=k,nftBouncer.apiURL=https://x:9876")
	dec := yaml.NewDecoder(strings.NewReader(out))
	for {
		var v map[string]any
		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// scriptForTest runs a maintainer script with every system tool stubbed and
// returns the calls it made.
func scriptForTest(t *testing.T, script string, args ...string) string {
	t.Helper()
	calls, _ := scriptOnHost(t, true, true, script, args...)
	return calls
}

// scriptOnHost is scriptForTest where the services are running or not, and the
// configuration is one that the new version takes or not. It returns what the
// script said as well.
func scriptOnHost(t *testing.T, running, valid bool, script string, args ...string) (calls, said string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	for _, n := range []string{"getent", "groupadd", "useradd", "chown", "chmod", "systemctl", "sleep"} {
		writeForTest(t, filepath.Join(dir, n), "#!/bin/sh\necho \""+n+" $*\" >> "+log+"\n", 0o755)
	}
	fails := "nothing"
	switch {
	case !running:
		fails = "is-active"
	case !valid:
		fails = "reload" // ExecReload validates
	}
	writeForTest(t, filepath.Join(dir, "systemctl"), "#!/bin/sh\necho \"systemctl $*\" >> "+log+"\n[ \"$1\" != "+fails+" ]\n", 0o755)
	bindii := "#!/bin/sh\necho \"bindii $*\" >> " + log + "\n"
	if !valid {
		bindii += "echo 'bindii.yaml: mode: unknown value' >&2\nexit 1\n"
	}
	writeForTest(t, filepath.Join(dir, "bindii"), bindii, 0o755)
	body, err := os.ReadFile("../../deploy/packaging/" + script)
	if err != nil {
		t.Fatal(err)
	}
	// Pretend systemd is running, whatever this host is.
	src := strings.NewReplacer("/run/systemd/system", dir, "/usr/bin/bindii ", filepath.Join(dir, "bindii")+" ").Replace(string(body))
	cmd := exec.Command("/bin/sh", append([]string{"-c", src, script}, args...)...) // #nosec G204 -- repository script with stubs
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b, _ := os.ReadFile(log)
	return string(b), string(out)
}

// The package restarts a running Bindii onto the new version. If that does not take
// the configuration, it would not start, and the site would be gone: the old one goes
// on then.
func TestUpgradeKeepsBindiiRunning(t *testing.T) {
	for name, c := range map[string]struct {
		args           []string
		running, valid bool
		restarted      bool
		says, not      string
	}{
		"deb, first":                  {[]string{"configure", ""}, false, true, false, "not started", "restarted"},
		"rpm, first":                  {[]string{"1"}, false, true, false, "not started", "restarted"},
		"deb, upgrade":                {[]string{"configure", "0.1.0"}, true, true, true, "restarted", "not started"},
		"rpm, upgrade":                {[]string{"2"}, true, true, true, "restarted", "not started"},
		"upgrade, not running":        {[]string{"configure", "0.1.0"}, false, true, false, "", "restarted"},
		"upgrade, no longer valid":    {[]string{"configure", "0.1.0"}, true, false, false, "unknown value", "restarted onto"},
		"rpm, upgrade, not valid":     {[]string{"2"}, true, false, false, "systemctl restart bindii", "restarted onto"},
		"not running, and not valid":  {[]string{"configure", "0.1.0"}, false, false, false, "", "restarted"},
		"first, and nothing is there": {[]string{"configure"}, false, false, false, "not started", "restarted"},
	} {
		calls, said := scriptOnHost(t, c.running, c.valid, "postinstall.sh", c.args...)
		if got := strings.Contains(calls, "restart bindii.service"); got != c.restarted {
			t.Errorf("%s: restarted %t:\n%s", name, got, calls)
		}
		if !strings.Contains(said, c.says) || strings.Contains(said, c.not) {
			t.Errorf("%s: %s", name, said)
		}
	}
}

// If the restart fails all the same, the package does not say that it went well.
func TestUpgradeSaysThatTheRestartFailed(t *testing.T) {
	body, err := os.ReadFile("../../deploy/packaging/postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, n := range []string{"getent", "bindii", "sleep"} {
		writeForTest(t, filepath.Join(dir, n), "#!/bin/sh\n", 0o755)
	}
	writeForTest(t, filepath.Join(dir, "systemctl"), "#!/bin/sh\n[ \"$1\" != try-restart ]\n", 0o755)
	src := strings.NewReplacer("/run/systemd/system", dir, "/usr/bin/bindii ", filepath.Join(dir, "bindii")+" ").Replace(string(body))
	cmd := exec.Command("/bin/sh", "-c", src, "postinstall.sh", "configure", "0.1.0") // #nosec G204 -- repository script with stubs
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil || strings.Contains(string(out), "has been restarted") || !strings.Contains(string(out), "could not be restarted") {
		t.Errorf("%v: %s", err, out)
	}
}

// The new version starts, and ends at once, because something else has the port.
func TestUpgradeThatDoesNotLast(t *testing.T) {
	body, err := os.ReadFile("../../deploy/packaging/postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, n := range []string{"getent", "bindii", "sleep"} {
		writeForTest(t, filepath.Join(dir, n), "#!/bin/sh\n", 0o755)
	}
	gone := filepath.Join(dir, "gone")
	writeForTest(t, filepath.Join(dir, "systemctl"), "#!/bin/sh\ncase $1 in try-restart) : > "+gone+" ;; is-active) [ ! -e "+gone+" ] ;; esac\n", 0o755)
	src := strings.NewReplacer("/run/systemd/system", dir, "/usr/bin/bindii ", filepath.Join(dir, "bindii")+" ").Replace(string(body))
	cmd := exec.Command("/bin/sh", "-c", src, "postinstall.sh", "configure", "0.1.0") // #nosec G204 -- repository script with stubs
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil || strings.Contains(string(out), "has been restarted") || !strings.Contains(string(out), "could not be restarted") {
		t.Errorf("%v: %s", err, out)
	}
}

// An operator's own unit may have no ExecReload.
func TestUpgradeWithoutReload(t *testing.T) {
	body, err := os.ReadFile("../../deploy/packaging/postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, n := range []string{"getent", "bindii", "sleep"} {
		writeForTest(t, filepath.Join(dir, n), "#!/bin/sh\n", 0o755)
	}
	writeForTest(t, filepath.Join(dir, "systemctl"), "#!/bin/sh\n[ \"$1\" != show ] || echo no\n[ \"$1\" != reload ]\n", 0o755)
	src := strings.NewReplacer("/run/systemd/system", dir, "/usr/bin/bindii ", filepath.Join(dir, "bindii")+" ").Replace(string(body))
	cmd := exec.Command("/bin/sh", "-c", src, "postinstall.sh", "configure", "0.1.0") // #nosec G204 -- repository script with stubs
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "has been restarted") {
		t.Errorf("%v: %s", err, out)
	}
}

func TestDaemonRemovalKeepsBouncer(t *testing.T) {
	if calls := scriptForTest(t, "preremove.sh", "remove"); strings.Contains(calls, "bindii-bouncer-nft") {
		t.Errorf("removing the daemon package disables another package's service:\n%s", calls)
	}
}

// A DaemonSet's pods cannot share a claim, which used to be dropped without
// a word.
func TestChartRefusesClaimWithDaemonSet(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	args := []string{"template", "t", "../../deploy/helm/bindii", "--set", "upstream.url=http://x,kind=DaemonSet"}
	if out, err := exec.Command("helm", args...).CombinedOutput(); err != nil { // #nosec G204 -- fixed arguments
		t.Fatalf("a plain DaemonSet does not render: %s", out)
	}
	args[len(args)-1] += ",persistence.existingClaim=mine"
	if out, err := exec.Command("helm", args...).CombinedOutput(); err == nil || !strings.Contains(string(out), "existingClaim") { // #nosec G204 -- fixed arguments
		t.Fatalf("existingClaim ignored: %v", err)
	}
}

// A failing feed puts its URL into the daemon's status, in an error message.
func TestBundleReducesURLsInDaemonOutput(t *testing.T) {
	in := `{"last_error": "GET https://feeds.example/s3cr3t-tok/index.json: 404 Not Found", "next": "see http://u:pw@h.example:8443/a?b=c, then retry"}`
	got := redactURLs(in)
	if strings.Contains(got, "s3cr3t") || strings.Contains(got, "pw") || strings.Contains(got, "b=c") {
		t.Errorf("leaks: %s", got)
	}
	if !strings.Contains(got, "https://feeds.example/[REDACTED]: 404") && !strings.Contains(got, "https://feeds.example/[REDACTED] 404") {
		t.Errorf("the host or the error is lost: %s", got)
	}
}
