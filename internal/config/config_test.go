package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
)

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func fieldErrors(t *testing.T, err error) Errors {
	t.Helper()
	var errs Errors
	if !errors.As(err, &errs) {
		t.Fatalf("expected config.Errors, got %T: %v", err, err)
	}
	return errs
}

func hasPath(errs Errors, path string) bool {
	for _, e := range errs {
		if e.Path == path {
			return true
		}
	}
	return false
}

func TestLoadDefaults(t *testing.T) {
	s, err := Load("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Config()
	if c.Server.Listen != ":8080" || c.Mode != ModeShadow || c.State.MaxMemoryMB != 256 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if c.Server.ShutdownTimeout.D() != 15*time.Second {
		t.Fatalf("shutdown timeout = %v", c.Server.ShutdownTimeout)
	}
}

func TestLoadValidFile(t *testing.T) {
	p := writeFile(t, t.TempDir(), "bindii.yaml", `
server:
  listen: ":9090"
  shutdown_timeout: 3s
  trusted_proxies: ["10.0.0.0/8", "192.0.2.1"]
upstream:
  url: "https://app.internal:8443"
mode: enforce
logging:
  level: debug
  format: text
state:
  max_memory_mb: 512
`)
	s, err := Load(p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Config()
	if c.Server.Listen != ":9090" || c.Mode != ModeEnforce || c.State.MaxMemoryMB != 512 {
		t.Fatalf("unexpected: %+v", c)
	}
	if c.Server.AdminListen != "127.0.0.1:9876" {
		t.Fatalf("defaults not merged: %q", c.Server.AdminListen)
	}
	if len(c.Server.TrustedProxies) != 2 {
		t.Fatalf("trusted proxies: %v", c.Server.TrustedProxies)
	}
}

func TestUnknownKeysReportedWithPaths(t *testing.T) {
	p := writeFile(t, t.TempDir(), "bindii.yaml", `
server:
  listen: ":9090"
  lisen: ":1"
bogus: true
`)
	_, err := Load(p, nil, nil)
	errs := fieldErrors(t, err)
	if !hasPath(errs, "server.lisen") || !hasPath(errs, "bogus") {
		t.Fatalf("missing unknown key errors: %v", errs)
	}
	for _, e := range errs {
		if e.Line == 0 {
			t.Fatalf("expected line numbers: %v", e)
		}
	}
}

func TestWrongTypes(t *testing.T) {
	p := writeFile(t, t.TempDir(), "bindii.yaml", `
server:
  shutdown_timeout: 15
  trusted_proxies: "10.0.0.0/8"
state:
  max_memory_mb: lots
`)
	_, err := Load(p, nil, nil)
	errs := fieldErrors(t, err)
	for _, want := range []string{"server.shutdown_timeout", "server.trusted_proxies", "state.max_memory_mb"} {
		if !hasPath(errs, want) {
			t.Errorf("missing error for %s in %v", want, errs)
		}
	}
}

func TestValidationReportsEveryError(t *testing.T) {
	p := writeFile(t, t.TempDir(), "bindii.yaml", `
server:
  listen: "nope"
  admin_listen: "0.0.0.0:9876"
  trusted_proxies: ["10.0.0.0/33"]
upstream:
  url: "ftp://x"
mode: yolo
logging:
  level: loud
state:
  max_memory_mb: 16
`)
	_, err := Load(p, nil, nil)
	errs := fieldErrors(t, err)
	for _, want := range []string{
		"server.listen", "server.admin_listen", "server.trusted_proxies[0]",
		"upstream.url", "mode", "logging.level", "state.max_memory_mb",
	} {
		if !hasPath(errs, want) {
			t.Errorf("missing error for %s in %v", want, errs)
		}
	}
}

func TestOutOfRangeMemory(t *testing.T) {
	for _, v := range []string{"31", "65537"} {
		_, err := Load("", nil, map[string]string{"state.max_memory_mb": v})
		if !hasPath(fieldErrors(t, err), "state.max_memory_mb") {
			t.Fatalf("%s accepted", v)
		}
	}
	for _, v := range []string{"32", "65536"} {
		if _, err := Load("", nil, map[string]string{"state.max_memory_mb": v}); err != nil {
			t.Fatalf("%s rejected: %v", v, err)
		}
	}
}

func TestAdminRemoteRequiresOptInAndTLS(t *testing.T) {
	flags := map[string]string{"server.admin_listen": "0.0.0.0:9876"}
	if _, err := Load("", nil, flags); err == nil {
		t.Fatal("non-loopback admin accepted without opt-in")
	}
	flags["admin.allow_remote"] = "true"
	if _, err := Load("", nil, flags); !hasPath(fieldErrors(t, err), "admin.tls") {
		t.Fatal("non-loopback admin accepted without TLS")
	}
	flags["admin.tls.cert_file"] = "/c"
	flags["admin.tls.key_file"] = "/k"
	if _, err := Load("", nil, flags); err != nil {
		t.Fatalf("remote admin with TLS rejected: %v", err)
	}
	for _, a := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if _, err := Load("", nil, map[string]string{"server.admin_listen": a}); err != nil {
			t.Fatalf("loopback %s rejected: %v", a, err)
		}
	}
}

func TestEnvOverridesAndPrecedence(t *testing.T) {
	p := writeFile(t, t.TempDir(), "bindii.yaml", `
server:
  listen: ":1111"
logging:
  level: warn
mode: enforce
`)
	env := []string{
		"BINDII_SERVER__LISTEN=:2222",
		"BINDII_LOGGING__LEVEL=error",
		"BINDII_SERVER__TRUSTED_PROXIES=[10.0.0.0/8, 172.16.0.0/12]",
		"PATH=/usr/bin",
	}
	flags := map[string]string{"logging.level": "debug"}
	s, err := Load(p, env, flags)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Config()
	if c.Server.Listen != ":2222" {
		t.Errorf("env did not override file: %q", c.Server.Listen)
	}
	if c.Logging.Level != "debug" {
		t.Errorf("flag did not override env: %q", c.Logging.Level)
	}
	if c.Mode != ModeEnforce {
		t.Errorf("file did not override default: %q", c.Mode)
	}
	if len(c.Server.TrustedProxies) != 2 {
		t.Errorf("list env override: %v", c.Server.TrustedProxies)
	}
}

func TestEnvUnknownKey(t *testing.T) {
	_, err := Load("", []string{"BINDII_SERVER__NOPE=1"}, nil)
	if !hasPath(fieldErrors(t, err), "server.nope") {
		t.Fatalf("unknown env key not reported: %v", err)
	}
}

func TestEnvBadType(t *testing.T) {
	_, err := Load("", []string{"BINDII_STATE__MAX_MEMORY_MB=abc"}, nil)
	if !hasPath(fieldErrors(t, err), "state.max_memory_mb") {
		t.Fatalf("bad env type not reported: %v", err)
	}
}

func TestPermissionChecks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	dir := t.TempDir()
	p := writeFile(t, dir, "bindii.yaml", "mode: shadow\n")
	if err := os.Chmod(p, 0o602); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p, nil, nil); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("world-writable accepted: %v", err)
	}
	if err := os.Chmod(p, 0o620); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Warnings) != 1 {
		t.Fatalf("expected group-writable warning, got %v", s.Warnings)
	}
}

func TestEmptyAndMultiDocument(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(writeFile(t, dir, "empty.yaml", ""), nil, nil); err != nil {
		t.Fatalf("empty file: %v", err)
	}
	if _, err := Load(writeFile(t, dir, "multi.yaml", "mode: shadow\n---\nmode: enforce\n"), nil, nil); err == nil {
		t.Fatal("multi-document accepted")
	}
	if _, err := Load(writeFile(t, dir, "list.yaml", "- a\n"), nil, nil); err == nil {
		t.Fatal("non-mapping root accepted")
	}
	if _, err := Load(writeFile(t, dir, "dup.yaml", "mode: shadow\nmode: enforce\n"), nil, nil); err == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestParseByteSize(t *testing.T) {
	cases := map[string]int64{"64KiB": 65536, "1MB": 1000000, "10": 10, "2 MiB": 2 << 20, "0B": 0}
	for in, want := range cases {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Errorf("%q = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "-1", "abc", "1.5MB", "99999999999999999GiB"} {
		if _, err := ParseByteSize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestReloadKeepsLastGood(t *testing.T) {
	old := DebounceInterval
	DebounceInterval = 50 * time.Millisecond
	t.Cleanup(func() { DebounceInterval = old })

	dir := t.TempDir()
	p := writeFile(t, dir, "bindii.yaml", "mode: shadow\n")
	r, err := NewReloadable(p, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ch, unsub := r.Subscribe()
	defer unsub()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { _ = Watch(ctx, r); close(done) }()

	writeFile(t, dir, "bindii.yaml", "mode: enforce\n")
	select {
	case s := <-ch:
		if s.Config().Mode != ModeEnforce {
			t.Fatalf("got mode %q", s.Config().Mode)
		}
	case <-time.After(time.Minute):
		t.Fatal("no snapshot after valid change")
	}

	writeFile(t, dir, "bindii.yaml", "mode: nonsense\n")
	select {
	case s := <-ch:
		t.Fatalf("invalid config published: %q", s.Config().Mode)
	case <-time.After(500 * time.Millisecond):
	}
	if r.Current().Config().Mode != ModeEnforce {
		t.Fatalf("last good config lost: %q", r.Current().Config().Mode)
	}
	if err := r.Reload(); err == nil {
		t.Fatal("manual reload of invalid file succeeded")
	}
	cancel()
	<-done
}

// The daemon opens its database and more between loading the configuration and
// watching it. A change in that time must not wait for the next one.
func TestChangeBeforeWatchingIsSeen(t *testing.T) {
	old := DebounceInterval
	DebounceInterval = 10 * time.Millisecond
	t.Cleanup(func() { DebounceInterval = old })
	for name, c := range map[string]struct {
		after string
		want  int
	}{"changed": {"mode: enforce\n", 1}, "same settings": {"mode: shadow # as before\n", 0}} {
		dir := t.TempDir()
		r, err := NewReloadable(writeFile(t, dir, "bindii.yaml", "mode: shadow\n"), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		ch, unsub := r.Subscribe()
		writeFile(t, dir, "bindii.yaml", c.after)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { _ = Watch(ctx, r); close(done) }()
		wait := time.Minute
		if c.want == 0 {
			wait = 300 * time.Millisecond
		}
		got := 0
		select {
		case <-ch:
			got = 1
		case <-time.After(wait):
		}
		if got != c.want {
			t.Errorf("%s: %d reloads, want %d", name, got, c.want)
		}
		cancel()
		<-done
		unsub()
	}
}

func TestReloadAtomicRename(t *testing.T) {
	old := DebounceInterval
	DebounceInterval = 50 * time.Millisecond
	t.Cleanup(func() { DebounceInterval = old })

	dir := t.TempDir()
	p := writeFile(t, dir, "bindii.yaml", "mode: shadow\n")
	r, err := NewReloadable(p, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ch, unsub := r.Subscribe()
	defer unsub()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	defer func() { cancel(); <-done }() // it reads DebounceInterval
	go func() { defer close(done); _ = Watch(ctx, r) }()
	time.Sleep(100 * time.Millisecond)

	tmp := writeFile(t, dir, "bindii.yaml.tmp", "mode: enforce\n")
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-ch:
		if s.Config().Mode != ModeEnforce {
			t.Fatalf("got %q", s.Config().Mode)
		}
	case <-time.After(time.Minute):
		t.Fatal("rename not picked up")
	}
}

// Some changes come without an event in the directory of the file, and there
// may be no events at all.
func TestReloadWithoutEvents(t *testing.T) {
	oldD, oldR, oldW := DebounceInterval, RecheckInterval, watchDir
	DebounceInterval, RecheckInterval = 20*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { DebounceInterval, RecheckInterval, watchDir = oldD, oldR, oldW })
	for name, c := range map[string]struct {
		link   func(old, new string) error
		events bool
	}{
		"linked file":        {os.Symlink, true},
		"file mounted alone": {os.Link, true}, // the same file under another directory
		"no watcher":         {os.Link, false},
	} {
		if watchDir = oldW; !c.events {
			watchDir = func(string) (*fsnotify.Watcher, error) { return nil, errors.New("too many open files") }
		}
		file := writeFile(t, t.TempDir(), "settings.yaml", "mode: shadow\n")
		path := filepath.Join(t.TempDir(), "bindii.yaml")
		if err := c.link(file, path); err != nil {
			t.Skip(err)
		}
		r, err := NewReloadable(path, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		ch, unsub := r.Subscribe()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- Watch(ctx, r) }()
		for _, step := range []struct {
			content string
			want    string
		}{{"mode: enforce\n", ModeEnforce}, {"mode: nonsense\n", ""}, {"mode: canary\n", ModeCanary}} {
			if err := os.WriteFile(file, []byte(step.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if step.want == "" {
				time.Sleep(200 * time.Millisecond) // refused, and the last good one stays
				continue
			}
			select {
			case s := <-ch:
				if s.Config().Mode != step.want {
					t.Errorf("%s: got %q, want %q", name, s.Config().Mode, step.want)
				}
			case <-time.After(time.Minute):
				t.Errorf("%s: the change to %q is not picked up", name, step.want)
			}
		}
		cancel()
		if err := <-done; err != nil {
			t.Errorf("%s: %v", name, err)
		}
		unsub()
	}
}

func TestSubscribeUnsubscribe(t *testing.T) {
	p := writeFile(t, t.TempDir(), "bindii.yaml", "mode: shadow\n")
	r, err := NewReloadable(p, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, unsub := r.Subscribe()
	unsub()
	unsub() // idempotent
	if len(r.subs) != 0 {
		t.Fatal("subscriber not removed")
	}
}

func TestStaticAndFromConfig(t *testing.T) {
	c := Defaults()
	s, err := FromConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	st := NewStatic(s)
	if st.Current() != s {
		t.Fatal("static provider")
	}
	c.Mode = "bad"
	if _, err := FromConfig(c); err == nil {
		t.Fatal("invalid config accepted")
	}
}

func TestReservedEnvIgnored(t *testing.T) {
	if _, err := Load("", []string{"BINDII_CONFIG=/etc/bindii/bindii.yaml"}, nil); err != nil {
		t.Fatalf("BINDII_CONFIG treated as a key: %v", err)
	}
}

func TestChangedKeysAndRestartRequired(t *testing.T) {
	a := Defaults()
	b := Defaults()
	b.Logging.Level = "debug"
	b.Upstream.URL = "http://127.0.0.1:4000"
	b.Server.Listen = ":9999"
	got := ChangedKeys(&a, &b)
	want := []string{"logging.level", "server.listen", "upstream.url"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("changed = %v", got)
	}
	rr := RestartRequired(&a, &b)
	if strings.Join(rr, ",") != "server.listen" {
		t.Fatalf("restart required = %v", rr)
	}
	if len(ChangedKeys(&a, &a)) != 0 {
		t.Fatal("identical configs differ")
	}
}

func TestAliasesAndMergeKeys(t *testing.T) {
	dir := t.TempDir()
	good := writeFile(t, dir, "alias.yaml", "server:\n  listen: &l \":7000\"\n  admin_listen: \"127.0.0.1:7001\"\nupstream:\n  url: \"http://127.0.0.1:7002\"\nlogging: &lg\n  level: debug\n")
	s, err := Load(good, nil, nil)
	if err != nil {
		t.Fatalf("anchors rejected: %v", err)
	}
	if s.Config().Logging.Level != "debug" {
		t.Fatal("alias value lost")
	}
	aliasUse := writeFile(t, dir, "alias2.yaml", "server:\n  listen: &l \"127.0.0.1:7000\"\n  admin_listen: *l\n")
	s, err = Load(aliasUse, nil, nil)
	if err != nil {
		t.Fatalf("alias rejected: %v", err)
	}
	if s.Config().Server.AdminListen != "127.0.0.1:7000" {
		t.Fatalf("alias not resolved: %q", s.Config().Server.AdminListen)
	}
	// Overrides beneath an aliased mapping must still apply.
	viaAlias := writeFile(t, dir, "alias4.yaml", "server: &srv\n  listen: \":7100\"\nlogging: &lg\n  level: warn\n")
	s, err = Load(viaAlias, []string{"BINDII_LOGGING__LEVEL=debug"}, nil)
	if err != nil || s.Config().Logging.Level != "debug" {
		t.Fatalf("override beneath anchored mapping: %v", err)
	}
	// An anchor on a pruned key must not break decoding of its alias users.
	pruned := writeFile(t, dir, "alias5.yaml", "bogus: &a \"127.0.0.1:7200\"\nserver:\n  admin_listen: *a\n")
	_, err = Load(pruned, nil, nil)
	if errs := fieldErrors(t, err); !hasPath(errs, "bogus") || len(errs) != 1 {
		t.Fatalf("pruned anchor: %v", errs)
	}
	merge := writeFile(t, dir, "merge.yaml", "server:\n  <<: {listen: \":1\"}\n")
	_, err = Load(merge, nil, nil)
	errs := fieldErrors(t, err)
	if !strings.Contains(errs.Error(), "merge keys") {
		t.Fatalf("merge key message: %v", errs)
	}
}

// TestHotReloadableKeysMatchDocs keeps the restart warning honest: every
// key documented as hot-reloadable must be registered, and the warning must
// not fire for them.
func TestHotReloadableKeysMatchDocs(t *testing.T) {
	a := Defaults()
	b := Defaults()
	b.Mode = ModeEnforce
	b.Server.ProxyProtocol = true
	b.Server.TrustedProxies = []string{"10.0.0.0/8"}
	b.Identity.ForwardedHeaders = []string{"forwarded"}
	b.Identity.JA4Header = "X-JA4"
	b.Scoring.Enabled = false
	b.Scoring.Thresholds.Block = 90
	b.Scoring.Weights.DecoyHit = 50
	b.Scoring.SharedIP.IPOnlyCap = 50
	b.Scoring.Keys = []string{"ip"}
	b.Scoring.SessionCookie = "sid"
	b.Scenarios.Dirs = []string{"/x"}
	b.Scenarios.Disabled = []string{"a/b"}
	b.Scenarios.Overrides = map[string]ScenarioOverride{"a/b": {Disabled: true}}
	b.Scenarios.MaxFeedAction = "log"
	b.Scenarios.Bundled = false
	if rr := RestartRequired(&a, &b); len(rr) != 0 {
		t.Fatalf("hot-reloadable keys reported as needing a restart: %v", rr)
	}
	// The list in the documentation and the one in the code are the same.
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "configuration.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(doc), "Keys that are applied on reload today:")
	list, _, _ = strings.Cut(list, "Other keys")
	documented := map[string]bool{}
	for line := range strings.SplitSeq(list, "\n") {
		line, _, _ = strings.Cut(line, ";") // what needs a restart comes after it
		for _, m := range regexp.MustCompile("`([a-z0-9_]+(?:\\.[a-z0-9_*]+)*)`").FindAllStringSubmatch(line, -1) {
			documented[strings.TrimSuffix(m[1], ".*")] = true
		}
	}
	for k := range hotReloadable {
		if !documented[k] {
			t.Errorf("%s is applied on reload, and docs/configuration.md does not say so", k)
		}
	}
	for k := range documented {
		if !isHot(k) {
			t.Errorf("docs/configuration.md says that %s is applied on reload; Bindii would warn that it needs a restart", k)
		}
	}
	c := Defaults()
	c.Scenarios.QueueSize = 99
	c.Scoring.MaxEntries = 5000
	if rr := RestartRequired(&a, &c); len(rr) != 2 {
		t.Fatalf("restart-only keys not reported: %v", rr)
	}
}

func TestWebBotAuthDirectoryValidation(t *testing.T) {
	for _, u := range []string{"https://", "https:///keys", "https://user:pw@signer.example/keys"} {
		y := "allowlist:\n  web_bot_auth:\n    enabled: true\n    authorities: [shop.example]\n    trusted_directories: [\"" + u + "\"]\n"
		if _, err := Load(writeFile(t, t.TempDir(), "bindii.yaml", y), nil, nil); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
}

func TestWebBotAuthNeedsAuthorities(t *testing.T) {
	const y = "allowlist:\n  web_bot_auth:\n    enabled: true\n    trusted_directories: [\"https://keys.example/dir\"]\n"
	if _, err := Load(writeFile(t, t.TempDir(), "bindii.yaml", y), nil, nil); err == nil || !strings.Contains(err.Error(), "authorities") {
		t.Fatalf("accepted without authorities: %v", err)
	}
	for h, ok := range map[string]bool{"shop.example": true, "*.shop.example": true, "": false, "*": false, "*.": false, "https://shop.example": false, "shop.example:443": false, "a.*.example": false, "*.com": false, "münchen.example": false, "xn--mnchen-3ya.example": true, "localhost": true} {
		_, err := Load(writeFile(t, t.TempDir(), "bindii.yaml", y+"    authorities: [\""+h+"\"]\n"), nil, nil)
		if (err == nil) != ok {
			t.Errorf("%q: %v", h, err)
		}
	}
}

// A save that fails half way leaves an empty file, which must not switch
// the running configuration to the defaults.
func TestReloadRefusesEmptyFile(t *testing.T) {
	p := writeFile(t, t.TempDir(), "bindii.yaml", "mode: enforce\nupstream:\n  url: http://10.0.0.9:8080\nserver:\n  trusted_proxies: [10.0.0.0/8]\n")
	r, err := NewReloadable(p, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	err = r.Reload()
	if c := r.Current().Config(); c.Mode != ModeEnforce {
		t.Fatalf("empty file replaced the running configuration (err=%v): mode=%s upstream=%s trusted_proxies=%v", err, c.Mode, c.Upstream.URL, c.Server.TrustedProxies)
	}
}

func TestNonFiniteNumbersRejected(t *testing.T) {
	for _, y := range []string{
		"rollback:\n  max_block_rate: .nan\n",
		"rollback:\n  max_block_rate_multiplier: .nan\n",
		"rollback:\n  max_block_rate_multiplier: .inf\n",
		"scoring:\n  thresholds:\n    challenge: .nan\n    tarpit: .nan\n    block: .nan\n",
	} {
		if _, err := Load(writeFile(t, t.TempDir(), "bindii.yaml", y), nil, nil); err == nil {
			t.Errorf("accepted:\n%s", y)
		}
	}
}

func TestToolVariablesAreNotSettings(t *testing.T) {
	if _, err := Load(writeFile(t, t.TempDir(), "bindii.yaml", "mode: shadow\n"), []string{"BINDII_ADMIN_TOKEN=x", "BINDII_API_URL=x", "BINDII_API_KEY=x", "BINDII_API_KEY_FILE=x"}, nil); err != nil {
		t.Fatalf("the CLI token variable breaks loading: %v", err)
	}
}

// The directory a feed of this name would use holds every feed's scenarios.
func TestReservedFeedSourceNames(t *testing.T) {
	for _, name := range []string{"scenarios", "scenarios-staged"} {
		y := "feeds:\n  sources:\n    - name: " + name + "\n      path: /tmp/in\n      trusted_keys: []\n"
		if _, err := Load(writeFile(t, t.TempDir(), "bindii.yaml", y), nil, nil); err == nil || !strings.Contains(err.Error(), "is reserved") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUnknownKeySuggestions(t *testing.T) {
	for y, want := range map[string]string{
		"servr:\n  listen: ':1'\n":           "servr (line 1): unknown key (did you mean server?)",
		"server:\n  trustedProxies: []\n":    "unknown key (did you mean trusted_proxies?)",
		"server:\n  admin-listen: ':1'\n":    "unknown key (did you mean admin_listen?)",
		"rollback:\n  max_blokc_rate: 0.1\n": "unknown key (did you mean max_block_rate?)",
		"completely_different: 1\n":          "completely_different (line 1): unknown key",
		"server:\n  x: 1\n":                  "server.x (line 2): unknown key",
	} {
		_, err := Load(writeFile(t, t.TempDir(), "bindii.yaml", y), nil, nil)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v\nwant %s", y, err, want)
		} else if !strings.Contains(want, "mean") && strings.Contains(err.Error(), "did you mean") {
			t.Errorf("%q: far-fetched suggestion: %v", y, err)
		}
	}
}

// An empty variable is what Compose passes for "${MODE}" when MODE is not
// set. It must not replace what the file says.
func TestEmptyEnvVariableIsNotSet(t *testing.T) {
	p := writeFile(t, t.TempDir(), "bindii.yaml", "mode: enforce\nadmin: {socket: /run/b.sock}\n")
	snap, err := Load(p, []string{"BINDII_MODE=", "BINDII_ADMIN__SOCKET="}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := snap.Config(); c.Mode != ModeEnforce || c.Admin.Socket != "/run/b.sock" {
		t.Fatalf("mode %q, socket %q", c.Mode, c.Admin.Socket)
	}
	for _, empty := range []string{"''", `""`} {
		snap, err := Load(p, []string{"BINDII_ADMIN__SOCKET=" + empty}, nil)
		if err != nil || snap.Config().Admin.Socket != "" {
			t.Fatalf("%s does not turn the socket off: %v", empty, err)
		}
	}
}

// Every example in the documentation must load as it stands, apart from
// its placeholders.
func TestDocumentationExamplesLoad(t *testing.T) {
	docs, err := filepath.Glob("../../docs/*.md")
	if err != nil || len(docs) == 0 {
		t.Fatal("no documentation found", err)
	}
	known := map[string]bool{}
	for f := range reflect.TypeFor[Config]().Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		known[name] = true
	}
	fence := regexp.MustCompile("(?ms)^```ya?ml\n(.*?)^```")
	n := 0
	for _, doc := range append(docs, "../../README.md") {
		b, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range fence.FindAllSubmatch(b, -1) {
			key, _, _ := strings.Cut(strings.TrimSpace(regexp.MustCompile(`(?m)^#.*$`).ReplaceAllString(string(m[1]), "")), ":")
			if !known[key] {
				continue // a scenario, a Compose file, ...
			}
			n++
			yaml := strings.ReplaceAll(string(m[1]), "ed25519:BASE64PUBLICKEY", "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=")
			if _, err := Load(writeFile(t, t.TempDir(), "bindii.yaml", yaml), nil, nil); err != nil {
				t.Errorf("%s: %v\n%s", doc, err, yaml)
			}
		}
	}
	if n < 5 {
		t.Fatalf("only %d examples found", n)
	}
}

// Kubernetes sets these in every pod next to a Service named bindii.
func TestServiceLinksAreNotSettings(t *testing.T) {
	env := []string{"BINDII_SERVICE_HOST=10.0.0.1", "BINDII_SERVICE_PORT=80", "BINDII_SERVICE_PORT_HTTP=80", "BINDII_PORT=tcp://10.0.0.1:80", "BINDII_PORT_80_TCP=tcp://10.0.0.1:80",
		"BINDII_PORT_80_TCP_PROTO=tcp", "BINDII_PORT_80_TCP_PORT=80", "BINDII_PORT_80_TCP_ADDR=10.0.0.1"}
	if _, err := Load("", env, nil); err != nil {
		t.Fatal(err)
	}
	for _, mistake := range []string{"BINDII_SERVER_LISTEN=:80", "BINDII_PORT=8080", "BINDII_MODES=x"} {
		if _, err := Load("", []string{mistake}, nil); err == nil {
			t.Errorf("%s accepted", mistake)
		}
		if _, err := Load("", SettingsOnly([]string{mistake}), nil); err != nil {
			t.Errorf("%s stops a command: %v", mistake, err)
		}
	}
	if snap, err := Load("", SettingsOnly([]string{"BINDII_MODE=enforce", "BINDII_STATE__DATA_DIR=/x"}), nil); err != nil || snap.Config().Mode != ModeEnforce || snap.Config().State.DataDir != "/x" {
		t.Fatalf("settings lost: %v", err)
	}
	if _, err := Load("", SettingsOnly([]string{"BINDII_STATE__DATADIR=/x"}), nil); err == nil {
		t.Fatal("a misspelt setting went unnoticed")
	}
}
