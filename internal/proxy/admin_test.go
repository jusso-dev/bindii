package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/admin"
	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
)

func TestAdminBackendOverServer(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer up.Close()
	cfg := testDefaults()
	cfg.Upstream.URL = up.URL
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.State.DataDir = t.TempDir()
	cfg.Allowlist.CIDRs = []string{"198.51.100.0/24"}
	cfg.Allowlist.VerifiedBots.Enabled = false
	cfg.Scenarios.Disabled = []string{"bindii/decoy-hti"}
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	b := NewAdminBackend(srv, "abc")
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	events, unsub := b.Subscribe(0)
	defer unsub()

	// A decoy hit is a detection, a decoy event and counted.
	addr := srv.Addrs()[0].String()
	for _, p := range []string{"/", "/.env"} {
		resp, err := http.Get("http://" + addr + p) // #nosec G107 -- loopback test
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}
	st := b.Status(ctx)
	if st.Version != "dev" || st.Commit != "abc" || st.Mode != "shadow" || st.Window.Requests < 2 || st.Health["proxy"] != "ok" {
		t.Fatalf("status: %+v", st)
	}

	// Manual decision: counted, inspectable, streamed to the dashboard.
	store := b.Decisions()
	now := time.Now()
	d, err := store.Add(ctx, decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.9", Action: "block", Origin: decision.OriginManual,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for got := false; !got; {
		select {
		case ev := <-events:
			got = ev.Kind == "decision" && ev.Client == "203.0.113.9"
		case <-deadline:
			t.Fatal("decision not streamed to the dashboard")
		}
	}
	if st := b.Status(ctx); st.Decisions.ByOrigin["manual"] != 1 {
		t.Fatalf("decision counts: %+v", st.Decisions)
	}
	in, err := b.Inspect("203.0.113.9")
	if err != nil || in.Effective == nil || in.Effective.ID != d.ID || len(in.Decisions) != 1 {
		t.Fatalf("inspect: %+v %v", in, err)
	}
	if len(in.Recent) == 0 || in.Recent[0].Kind != "decision" {
		t.Fatalf("decision event missing from inspect: %+v", in.Recent)
	}
	if _, err := b.Inspect("not an address/key"); err == nil {
		t.Fatal("bad inspect key accepted")
	}

	// Allowlist check.
	if r, _ := b.AllowCheck("198.51.100.4"); !r.Allowlisted {
		t.Fatalf("allowlist check: %+v", r)
	}
	if r, _ := b.AllowCheck("203.0.113.4"); r.Allowlisted {
		t.Fatal("non-allowlisted address reported allowlisted")
	}
	if a := b.AllowList(); len(a.CIDRs) != 1 {
		t.Fatalf("allowlist: %+v", a)
	}

	// Decoys and scenarios report.
	if dr := b.Decoys(); len(dr.Decoys) == 0 {
		t.Fatal("no decoys listed")
	}
	if sr := b.Scenarios(); len(sr.Scenarios) == 0 {
		t.Fatal("no scenarios listed")
	}
	if sr, err := b.ReloadScenarios(); err != nil || len(sr.Warnings) != 1 || !strings.Contains(sr.Warnings[0], "bindii/decoy-hti") {
		t.Fatalf("a scenario that does not exist is disabled: %q, %v", sr.Warnings, err)
	}
	if b.ResumeRollout() {
		t.Fatal("resume reported a rollback that was not active")
	}
}

func TestActivityRequestCounter(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	a := newActivity(func() time.Time { return now })
	for i := 0; i < 5; i++ {
		a.countRequest(now.Add(-time.Duration(i) * time.Hour))
	}
	// A minute 24 hours older shares a slot with a recent one; a stale
	// slot is never counted in the window.
	a.countRequest(now.Add(-24*time.Hour - 30*time.Minute))
	if got := a.window().Requests; got != 5 {
		t.Fatalf("24h requests: %d", got)
	}
	// Reusing that slot for the current minute 24 hours later starts over.
	a.countRequest(now.Add(-30 * time.Minute))
	if got := a.window().Requests; got != 6 {
		t.Fatalf("after reuse: %d", got)
	}
}

// A busy key arriving after the minute's list is full still reaches the
// top (space-saving), and the map never grows past the cap.
func TestTopListAdmitsLateHeavyHitter(t *testing.T) {
	var m map[string]uint64
	for i := 0; i < maxMinuteKeys; i++ {
		m = incr(m, fmt.Sprintf("early-%d", i))
	}
	for i := 0; i < 100; i++ {
		m = incr(m, "late-heavy")
	}
	if len(m) != maxMinuteKeys || m["late-heavy"] < 100 {
		t.Fatalf("late heavy hitter: %d keys, count %d", len(m), m["late-heavy"])
	}
}

// A reconnecting client gets exactly the events it missed, in order, and
// a restarted recorder's ids are higher than the previous run's.
func TestActivityReplayAfterLastEventID(t *testing.T) {
	a := newActivity(time.Now)
	for i := 0; i < 30; i++ {
		a.mu.Lock()
		a.addLocked(admin.Event{Kind: "decision", Client: fmt.Sprint(i)})
		a.mu.Unlock()
	}
	a.mu.Lock()
	mid := a.recent[24].Seq
	a.mu.Unlock()
	ch, unsub := a.subscribe(mid)
	defer unsub()
	var got []string
	for len(got) < 5 {
		got = append(got, (<-ch).Client)
	}
	if fmt.Sprint(got) != "[25 26 27 28 29]" {
		t.Fatalf("replay after %d: %v", mid, got)
	}
	// New subscriber with no id: as many as fit, oldest first. A client that
	// is detected again and again must not hide the others.
	for n, want := range map[int]string{30: "0", 90: "26"} {
		a := newActivity(time.Now)
		a.mu.Lock()
		for i := range n {
			a.addLocked(admin.Event{Kind: "detection", Client: fmt.Sprint(i)})
		}
		a.mu.Unlock()
		ch2, unsub2 := a.subscribe(0)
		if first := <-ch2; first.Client != want {
			t.Errorf("of %d events, the backlog starts at %q, want %s", n, first.Client, want)
		}
		unsub2()
	}
	time.Sleep(time.Millisecond)
	b := newActivity(time.Now)
	b.mu.Lock()
	b.addLocked(admin.Event{})
	next := b.recent[0].Seq
	b.mu.Unlock()
	if next <= mid {
		t.Fatalf("ids went backwards after a restart: %d <= %d", next, mid)
	}
}

// Whoever touches a decoy is the surest attacker there is, and was in none of
// the counts, nor among the clients or detections of the dashboard.
func TestDecoyHitsAreCounted(t *testing.T) {
	for _, served := range []bool{true, false} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
		defer up.Close()
		cfg := deceptionConfig(t, up.URL, config.ModeShadow)
		cfg.Deception.ShadowServeDecoys = served
		srv, _ := startServer(t, cfg)
		b := NewAdminBackend(srv, "")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go b.Run(ctx)
		events, unsub := b.Subscribe(0)
		defer unsub()
		getAs(t, "http://"+srv.Addrs()[0].String(), "/.env", "203.0.113.90", nil)
		waitFor(t, func() bool { return b.Status(ctx).Window.Requests > 0 })
		w := b.Status(ctx).Window
		if w.Enforced["decoy"] > 0 != served || w.WouldAction["decoy"] > 0 == served {
			t.Errorf("served %t: enforced %v, would %v", served, w.Enforced, w.WouldAction)
		}
		top := b.Top(time.Hour)
		if len(top.Clients) != 1 || top.Clients[0].Key != "203.0.113.90" || len(top.Scenarios) != 1 || top.Scenarios[0].Key != "bindii/decoy-hit" {
			t.Errorf("served %t: clients %v, scenarios %v", served, top.Clients, top.Scenarios)
		}
		for {
			select {
			case ev := <-events:
				if ev.Kind != "detection" {
					continue
				}
				if ev.Client != "203.0.113.90" || ev.Action != "decoy" || ev.Path != "/.env" {
					t.Errorf("detection %+v", ev)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("served %t: no detection", served)
			}
			break
		}
	}
}

// A visitor who has passed the challenge goes on with the score that they were
// challenged for. None of that would have been stopped.
func TestPassedVisitorsAreNoDetections(t *testing.T) {
	srv, _ := passServer(t, "203.0.113.200", func(*config.Config) {})
	srv.Engine().AddStage(StageFunc{N: "score", F: func(context.Context, *RequestContext) (Action, error) {
		return Action{Kind: ActionChallenge, Reason: "enumeration", Scenario: "bindii/behaviour-score"}, nil
	}})
	b := NewAdminBackend(srv, "")
	w := dialWire(t, srv.Addrs()[0].String())
	_, page := w.send("GET /", chromeH1, "")
	_, _ = w.send("POST "+challengePath, chromeH1, solution(t, page))
	for range 20 {
		if resp, body := w.send("GET /", chromeH1, ""); body != "app" {
			t.Fatalf("not passed: %d", resp.StatusCode)
		}
	}
	waitFor(t, func() bool { return b.Status(t.Context()).Window.Requests >= 21 })
	st := b.Status(t.Context()).Window
	if st.Enforced["challenge"] != 1 || len(st.WouldAction) > 0 {
		t.Errorf("enforced %v, would %v", st.Enforced, st.WouldAction)
	}
	if top := b.Top(time.Hour).Clients; len(top) != 1 || top[0].Count != 1 {
		t.Errorf("most detected clients: %v", top)
	}
}

// The status is all that "bindii status" has to go by.
func TestStatusNamesScenariosThatDoNotLoad(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"a.yaml", "b.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("name: my/"+f[:1]+"\ntype: nonsense\nversion: 1\ndecision: {action: log}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := scoringConfig(t, "http://127.0.0.1:1", config.ModeEnforce)
	cfg.Scenarios.Dirs = []string{dir}
	srv, _ := startServer(t, cfg)
	h := NewAdminBackend(srv, "").Status(t.Context()).Health["scenarios"]
	if !strings.HasPrefix(h, "degraded: ") || !strings.Contains(h, "a.yaml:2: type") || !strings.HasSuffix(h, "and 1 more (bindii scenarios validate lists them)") {
		t.Errorf("health: %q", h)
	}
}

// What the dashboard has to say first: whether requests are inspected, and
// whether a challenged client has turned out to be a browser.
func TestStatusOfInspectionAndPasses(t *testing.T) {
	srv, _ := passServer(t, "203.0.113.9", func(c *config.Config) { c.Inspection.CircuitBreaker.ErrorThreshold = 1 })
	b := NewAdminBackend(srv, "")
	st := b.Status(t.Context())
	if st.Inspection != "" || st.Health["proxy"] != "ok" {
		t.Errorf("at first: %q, %q", st.Inspection, st.Health["proxy"])
	}
	for range 5 {
		srv.engine.breaker.record(time.Now())
	}
	if st = b.Status(t.Context()); st.Inspection != admin.InspectionBypassed || !strings.Contains(st.Health["proxy"], "bypassed") {
		t.Errorf("with an open breaker: %q, %q", st.Inspection, st.Health["proxy"])
	}
	s := srv.engine.Settings()
	s.FailClosed = true
	srv.engine.Apply(s)
	if st = b.Status(t.Context()); st.Inspection != admin.InspectionRefused {
		t.Errorf("failing closed: %q", st.Inspection)
	}

	passed := func(scope decision.Scope, v string) bool { return b.Passed(decision.Decision{Scope: scope, Value: v}) }
	srv.chal.remember(clientFor("203.0.113.9"), time.Now().Add(time.Hour).Unix())
	srv.chal.remember(clientFor("203.0.113.10"), time.Now().Add(-time.Hour).Unix())
	srv.chal.remember(clientFor("2001:db8:1:2::9"), time.Now().Add(time.Hour).Unix())
	for v, want := range map[string]bool{"203.0.113.9": true, "203.0.113.10": false, "203.0.113.11": false, "2001:db8:1:2::1": true} {
		if got := passed(decision.ScopeIP, v); got != want {
			t.Errorf("%s has passed: %t", v, got)
		}
	}
	for v, want := range map[string]bool{"2001:db8:1:2::/64": true, "2001:db8:1:3::/64": false, "2001:db8:1::/48": false, "203.0.113.0/24": false} {
		if got := passed(decision.ScopeCIDR, v); got != want {
			t.Errorf("%s has passed: %t", v, got)
		}
	}
	if !passed(decision.ScopeClient, "203.0.113.9|k") || passed(decision.ScopeCorrelation, "203.0.113.9") || passed(decision.ScopeASN, "64500") {
		t.Error("passes belong to addresses")
	}
}

func TestUptimeIsReadable(t *testing.T) {
	for d, want := range map[time.Duration]string{3 * time.Second: "3s", 59900 * time.Millisecond: "59s", 90 * time.Minute: "1h30m", 50 * time.Hour: "2d2h", 5 * time.Minute: "5m"} {
		if got := fmtUptime(d); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}
