package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/rollout"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// gateEngine builds an engine with a blocking stage, a fixed client IP per
// request (from X-Test-IP) and a rollout gate for cfg.
func gateEngine(t *testing.T, cfg config.Config, persist bool) (*Engine, *RolloutGate, *appliedLog) {
	t.Helper()
	if cfg.State.DataDir == "" {
		cfg.State.DataDir = t.TempDir()
	}
	cfg.Allowlist.VerifiedBots.Enabled = false
	e := newTestEngine(Settings{})
	e.SetResolver(func(r *http.Request) identity.Client {
		ip := netip.MustParseAddr(r.Header.Get("X-Test-IP"))
		return identity.Client{IP: ip, CorrelationKey: "corr-" + ip.String(), UserAgent: r.UserAgent(), IPSource: identity.SourceRemoteAddr}
	})
	e.SetStages([]Stage{StageFunc{N: "detect", F: func(_ context.Context, rc *RequestContext) (Action, error) {
		switch rc.Request.Header.Get("X-Test-Action") {
		case "block":
			return Action{Kind: ActionBlock, Reason: "test", Scenario: "test/s"}, nil
		case "manual":
			return Action{Kind: ActionBlock, Reason: "manual", EnforceInShadow: true}, nil
		}
		return Action{}, nil
	}}})
	g, err := NewRolloutGate(&cfg, e, GateOptions{Secret: []byte("0123456789abcdef0123456789abcdef"), Persist: persist}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	log := &appliedLog{}
	e.AddObserver(log)
	return e, g, log
}

type appliedLog struct {
	mu      sync.Mutex
	applied []Action
	outcome []string
}

func (l *appliedLog) Observe(rc *RequestContext) {
	l.mu.Lock()
	l.applied = append(l.applied, rc.Applied)
	l.outcome = append(l.outcome, rc.Rollout)
	l.mu.Unlock()
}

func (l *appliedLog) last() (Action, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.applied[len(l.applied)-1], l.outcome[len(l.outcome)-1]
}

func send(h http.Handler, ip, action, path string) int {
	r := httptest.NewRequest(http.MethodGet, "http://x"+path, nil)
	r.Header.Set("X-Test-IP", ip)
	r.Header.Set("X-Test-Action", action)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code
}

func TestGateModes(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		code    int
		outcome string
	}{
		{config.ModeShadow, http.StatusOK, OutcomeShadow},
		{config.ModeEnforce, http.StatusForbidden, OutcomeEnforced},
	} {
		cfg := testDefaults()
		cfg.Mode = tc.mode
		e, _, log := gateEngine(t, cfg, false)
		h := e.Handler(okHandler())
		if got := send(h, "203.0.113.9", "block", "/"); got != tc.code {
			t.Fatalf("%s: status %d", tc.mode, got)
		}
		a, outcome := log.last()
		if outcome != tc.outcome || (tc.mode == config.ModeShadow) != a.Shadow {
			t.Fatalf("%s: applied %+v outcome %s", tc.mode, a, outcome)
		}
		// Manual decisions marked enforce_in_shadow are enforced in shadow.
		if got := send(h, "203.0.113.9", "manual", "/"); got != http.StatusForbidden {
			t.Fatalf("%s: manual decision status %d", tc.mode, got)
		}
		// Non-enforcing requests pass untouched.
		if got := send(h, "203.0.113.9", "", "/"); got != http.StatusOK {
			t.Fatalf("%s: clean request %d", tc.mode, got)
		}
	}
}

func TestGateCanaryStable(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeCanary
	cfg.Rollout.CanaryPercent = 30
	cfg.Rollout.CanaryKey = "ip"
	e, _, _ := gateEngine(t, cfg, false)
	h := e.Handler(okHandler())
	enforced := 0
	for i := 0; i < 200; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		first := send(h, ip, "block", "/")
		for j := 0; j < 3; j++ {
			if send(h, ip, "block", "/") != first {
				t.Fatalf("%s flapped between enforced and shadow", ip)
			}
		}
		if first == http.StatusForbidden {
			enforced++
		}
	}
	if enforced < 30 || enforced > 95 {
		t.Fatalf("enforced %d of 200 at 30%%", enforced)
	}
}

func TestGateAllowlistRecordsButSkipsEnforcement(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Allowlist.CIDRs = []string{"192.0.2.0/24"}
	e, g, log := gateEngine(t, cfg, false)
	h := e.Handler(okHandler())
	if got := send(h, "192.0.2.5", "block", "/"); got != http.StatusOK {
		t.Fatalf("allowlisted client blocked: %d", got)
	}
	if _, outcome := log.last(); outcome != OutcomeAllowlisted {
		t.Fatalf("outcome %s", outcome)
	}
	// Health check path.
	if got := send(h, "203.0.113.1", "block", "/healthz"); got != http.StatusOK {
		t.Fatalf("health check blocked: %d", got)
	}
	// Path allowlist entries cannot be reached with dot segments.
	if got := send(h, "203.0.113.1", "block", "/healthz/../admin"); got != http.StatusForbidden {
		t.Fatalf("dot-segment path allowlisted: %d", got)
	}
	// Explicit manual decisions win over the allowlist (a compromised
	// partner inside an allowlisted range can still be blocked).
	if got := send(h, "192.0.2.5", "manual", "/"); got != http.StatusForbidden {
		t.Fatalf("manual decision on allowlisted client: %d", got)
	}
	rep := g.Reporter.Snapshot(time.Now())
	if len(rep.Allowlisted) < 2 || rep.WouldEnforce < 1 {
		t.Fatalf("allowlisted detections not recorded: %+v", rep)
	}
	// Spoofed crawler UA from a random IP is not allowlisted.
	if got := send(h, "203.0.113.1", "block", "/"); got != http.StatusForbidden {
		t.Fatalf("non-allowlisted client not blocked: %d", got)
	}
}

type panicGate struct{}

func (panicGate) Apply(*RequestContext, Action) Action { panic("gate failure") }
func (panicGate) Mode() string                         { return config.ModeEnforce }
func (panicGate) ForcedShadow() bool                   { return false }

func TestGateFailureFailsToShadow(t *testing.T) {
	e := newTestEngine(Settings{})
	e.SetStages([]Stage{StageFunc{N: "b", F: func(context.Context, *RequestContext) (Action, error) {
		return Action{Kind: ActionBlock}, nil
	}}})
	e.SetGate(panicGate{})
	var applied Action
	var outcome string
	e.AddObserver(ObserverFunc(func(rc *RequestContext) { applied, outcome = rc.Applied, rc.Rollout }))
	rec := serve(e.Handler(okHandler()))
	if rec.Code != http.StatusOK || !applied.Shadow || outcome != OutcomeGateError {
		t.Fatalf("gate failure: %d %+v %s", rec.Code, applied, outcome)
	}
}

func TestEngineWithoutGateCanaryFailsSafe(t *testing.T) {
	c := testDefaults()
	c.Mode = config.ModeCanary
	if !SettingsFromConfig(&c).Shadow {
		t.Fatal("canary without a gate must not enforce")
	}
}

func TestForcedShadowAndResume(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Rollback.MinRequests = 50
	cfg.Rollback.Window = config.Duration(time.Minute)
	cfg.State.DataDir = t.TempDir()
	e, g, log := gateEngine(t, cfg, true)
	var alerts []observe.Alert
	var amu sync.Mutex
	observe.DefaultAlerts.Subscribe(func(a observe.Alert) { amu.Lock(); alerts = append(alerts, a); amu.Unlock() })
	h := e.Handler(okHandler())
	for i := 0; i < 100; i++ {
		send(h, fmt.Sprintf("203.0.113.%d", i), "block", "/")
	}
	last := time.Now()
	g.tick(&last)
	if !g.ForcedShadow() {
		t.Fatalf("breaker did not trip: %+v", g.Breaker.Rates())
	}
	if got := send(h, "203.0.113.200", "block", "/"); got != http.StatusOK {
		t.Fatalf("forced shadow still enforcing: %d", got)
	}
	if _, outcome := log.last(); outcome != OutcomeForcedShadow {
		t.Fatalf("outcome %s", outcome)
	}
	// Manual decisions stay active during forced shadow.
	if got := send(h, "203.0.113.201", "manual", "/"); got != http.StatusForbidden {
		t.Fatalf("manual decision during forced shadow: %d", got)
	}
	amu.Lock()
	tripped := false
	for _, a := range alerts {
		if a.Name == "rollback_tripped" {
			tripped = true
		}
	}
	amu.Unlock()
	if !tripped {
		t.Fatal("no rollback alert")
	}
	// State survives a restart.
	st, err := rollout.LoadState(cfg.State.DataDir)
	if err != nil || !st.Breaker.Tripped {
		t.Fatalf("persisted state: %+v %v", st, err)
	}
	e2, g2, _ := gateEngine(t, cfg, true)
	_ = e2
	if !g2.ForcedShadow() {
		t.Fatal("restart cleared forced shadow")
	}
	// Operator resume via the CLI request file.
	if err := rollout.RequestResume(cfg.State.DataDir); err != nil {
		t.Fatal(err)
	}
	g.tick(&last)
	if g.ForcedShadow() {
		t.Fatal("resume request not applied")
	}
	if got := send(h, "203.0.113.202", "block", "/"); got != http.StatusForbidden {
		t.Fatalf("enforcement not resumed: %d", got)
	}
	// The resume starts a fresh window: the earlier spike does not re-trip.
	g.tick(&last)
	if g.ForcedShadow() {
		t.Fatal("re-tripped on the spike it just cleared")
	}
}

func TestDecisionsAreShadowWhileForced(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	e, g, _ := gateEngine(t, cfg, false)
	_ = e
	if g.RecordShadow() {
		t.Fatal("enforce mode recording shadow decisions")
	}
	g.Breaker.Restore(rollout.State{Tripped: true, TrippedAt: time.Now()})
	if !g.RecordShadow() {
		t.Fatal("forced shadow must record shadow decisions")
	}
}

func TestGateReloadChangesMode(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeShadow
	e, g, _ := gateEngine(t, cfg, false)
	h := e.Handler(okHandler())
	if send(h, "203.0.113.5", "block", "/") != http.StatusOK {
		t.Fatal("shadow enforced")
	}
	cfg.Mode = config.ModeEnforce
	cfg.Allowlist.VerifiedBots.Enabled = false
	g.Reload(&cfg)
	if send(h, "203.0.113.5", "block", "/") != http.StatusForbidden {
		t.Fatal("reload to enforce not applied")
	}
	// A broken allowlist file keeps the previous allowlist but applies the
	// mode.
	cfg.Allowlist.CIDRFiles = []string{"/nonexistent/allow.txt"}
	cfg.Mode = config.ModeShadow
	g.Reload(&cfg)
	if g.Mode() != config.ModeShadow {
		t.Fatal("mode not applied with a broken allowlist file")
	}
}

func TestBreakerRateIsModeIndependent(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeCanary
	cfg.Rollout.CanaryPercent = 10
	cfg.Rollout.CanaryKey = "ip"
	cfg.Rollback.MinRequests = 50
	e, g, _ := gateEngine(t, cfg, false)
	h := e.Handler(okHandler())
	// 30% of requests are detections. The breaker measures the would-be
	// rate (what enforce would block) in every mode, so canary sees 30%,
	// the rate canary clients actually experience.
	for i := 0; i < 1000; i++ {
		action := ""
		if i%10 < 3 {
			action = "block"
		}
		send(h, fmt.Sprintf("10.0.%d.%d", i/250, i%250), action, "/")
	}
	r := g.Breaker.Rates()
	if r.WindowRate < 0.29 || r.WindowRate > 0.31 {
		t.Fatalf("canary rate %.4f, want the would-be rate 0.30", r.WindowRate)
	}
}

func TestCanaryDecisionsOutsideCanaryAreShadow(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeCanary
	cfg.Rollout.CanaryPercent = 20
	cfg.Rollout.CanaryKey = "ip"
	_, g, _ := gateEngine(t, cfg, false)
	now := time.Now()
	agree, shadow := 0, 0
	for i := 0; i < 300; i++ {
		ip := fmt.Sprintf("10.9.%d.%d", i/200, i%200)
		rc := &RequestContext{ReceivedAt: now, Client: identity.Client{IP: netip.MustParseAddr(ip)}}
		byReq := g.ShadowForRequest(rc)
		byKey := g.ShadowForKey(scoring.Key{Kind: scoring.KeyIP, Val: ip}, now)
		if byReq == byKey {
			agree++
		}
		if byKey {
			shadow++
		}
	}
	if agree != 300 {
		t.Fatalf("request and key bucketing disagree for %d of 300", 300-agree)
	}
	if shadow < 200 || shadow > 270 {
		t.Fatalf("%d of 300 shadow at 20%% canary", shadow)
	}
}

func TestSecureForwardedProto(t *testing.T) {
	g := &RolloutGate{}
	mk := func(src string, xfp ...string) *RequestContext {
		r := httptest.NewRequest("GET", "http://x/", nil)
		for _, v := range xfp {
			r.Header.Add("X-Forwarded-Proto", v)
		}
		return &RequestContext{Request: r, Client: identity.Client{IPSource: src}}
	}
	cases := []struct {
		rc   *RequestContext
		want bool
	}{
		{mk(identity.SourceXForwardedFor, "https"), true},
		{mk(identity.SourceXForwardedFor, "https", "http"), false},
		{mk(identity.SourceXForwardedFor, "https, http"), false},
		{mk(identity.SourceProxyProtocol, "https"), false},
		{mk(identity.SourceRemoteAddr, "https"), false},
	}
	for i, c := range cases {
		if got := g.secure(c.rc); got != c.want {
			t.Errorf("case %d: %v", i, got)
		}
	}
}

func TestPromotionThroughGateDoesNotTrip(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeShadow
	cfg.Rollback.MinRequests = 100
	e, g, _ := gateEngine(t, cfg, false)
	h := e.Handler(okHandler())
	steady := func() {
		for i := 0; i < 500; i++ {
			action := ""
			if i%50 == 0 { // 2%
				action = "block"
			}
			send(h, fmt.Sprintf("10.7.%d.%d", i/250, i%250), action, "/")
		}
	}
	last := time.Now()
	for _, mode := range []string{config.ModeShadow, config.ModeCanary, config.ModeEnforce} {
		cfg.Mode = mode
		g.Reload(&cfg)
		steady()
		g.tick(&last)
		if g.ForcedShadow() {
			t.Fatalf("tripped after promotion to %s at a steady rate: %+v", mode, g.Breaker.State())
		}
	}
}

func TestLogSampler(t *testing.T) {
	now := time.Unix(100, 0)
	var dropped uint64
	l := newLogSampler(3, func() time.Time { return now })
	l.log = func(n uint64) { dropped = n }
	ok := 0
	for i := 0; i < 10; i++ {
		if l.allow() {
			ok++
		}
	}
	now = now.Add(time.Second)
	l.allow()
	if ok != 3 || dropped != 7 {
		t.Fatalf("allowed %d, dropped %d", ok, dropped)
	}
}
