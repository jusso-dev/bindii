package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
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
		source := identity.SourceRemoteAddr
		if strings.HasPrefix(ip.String(), "10.1.") { // a proxy that is trusted says so
			source = identity.SourceXForwardedFor
		}
		return identity.Client{IP: ip, CorrelationKey: "corr-" + ip.String(), UserAgent: r.UserAgent(), IPSource: source}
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
	// An IPv6 host is in the canary with all its addresses or with none, and a
	// decision on all of them follows.
	for i := range 100 {
		host := fmt.Sprintf("2001:db8:7:%x::", i)
		want := g.ShadowForKey(scoring.Key{Kind: scoring.KeyPrefix, Val: host + "/64"}, now)
		for n := range 5 {
			ip := netip.MustParseAddr(fmt.Sprintf("%s%x", host, n+1))
			byReq := g.ShadowForRequest(&RequestContext{ReceivedAt: now, Client: identity.Client{IP: ip}})
			if byKey := g.ShadowForKey(scoring.Key{Kind: scoring.KeyIP, Val: ip.String()}, now); byReq != want || byKey != want {
				t.Fatalf("%s: a decision on the /64 is a shadow: %t, one on the address: %t, the request is outside the canary: %t", ip, want, byKey, byReq)
			}
		}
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

// A bot signs the host it visits, and the client chooses the Host header
// the signature is checked against, so the host must be one of ours.
func TestWebBotAuthRefusesSignaturesForOtherSites(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"%s"}]}`, base64.RawURLEncoding.EncodeToString(pub))
	}))
	defer dir.Close()
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Allowlist.VerifiedBots.Enabled = false
	cfg.Allowlist.WebBotAuth.Enabled = true
	cfg.Allowlist.WebBotAuth.TrustedDirectories = []string{dir.URL}
	cfg.Allowlist.WebBotAuth.Authorities = []string{"shop.example"}
	e := newTestEngine(Settings{})
	attacker := netip.MustParseAddr("203.0.113.66")
	e.SetResolver(func(*http.Request) identity.Client {
		return identity.Client{IP: attacker, IPSource: identity.SourceRemoteAddr}
	})
	e.SetStages([]Stage{StageFunc{N: "detect", F: func(context.Context, *RequestContext) (Action, error) {
		return Action{Kind: ActionBlock, Scenario: "test/s"}, nil
	}}})
	g, err := NewRolloutGate(&cfg, e, GateOptions{Secret: []byte("0123456789abcdef0123456789abcdef"), HTTPClient: dir.Client()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close(context.Background()) })
	h := e.Handler(okHandler())

	now := time.Now().Unix()
	params := fmt.Sprintf(`("@authority");created=%d;expires=%d;keyid="%s";tag="web-bot-auth"`, now, now+3600, rollout.Thumbprint(pub))
	send := func(signedFor, host string) int {
		sig := ed25519.Sign(priv, []byte("\"@authority\": "+signedFor+"\n\"@signature-params\": "+params))
		r := httptest.NewRequest(http.MethodGet, "https://shop.example/admin", nil)
		r.TLS = &tls.ConnectionState{ServerName: "shop.example"}
		r.Host = host
		r.Header.Set("Signature-Input", "sig1="+params)
		r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}
	// A signature made for another site, replayed here with its Host.
	replay := func() {
		t.Helper()
		if code := send("other.example", "other.example"); code != http.StatusForbidden || g.dynamicallyAllowed(attacker) {
			t.Fatalf("signature for another site: status %d, exempt at bouncers %v", code, g.dynamicallyAllowed(attacker))
		}
	}
	replay()
	deadline := time.Now().Add(5 * time.Second) // the key directory loads in the background
	for send("shop.example", "shop.example") != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("a valid signature for this site was never accepted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	g.forgetDynamic()
	replay() // now that the key is known
}

// A stored shadow block is only reported, so it must not replace a live
// challenge while actions are enforced.
func TestShadowDecisionDoesNotMaskLiveAction(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	e, _, log := gateEngine(t, cfg, false)
	run := func(stored Action) (Action, string) {
		e.SetStages([]Stage{
			StageFunc{N: "stored", F: func(context.Context, *RequestContext) (Action, error) { return stored, nil }},
			StageFunc{N: "scoring", F: func(context.Context, *RequestContext) (Action, error) {
				return Action{Kind: ActionChallenge, Reason: "behaviour_score"}, nil
			}},
		})
		send(e.Handler(okHandler()), "203.0.113.9", "", "/")
		return log.last()
	}
	if a, outcome := run(Action{}); outcome != OutcomeEnforced {
		t.Fatalf("control: %+v %s", a, outcome)
	}
	if a, outcome := run((&DeceptionService{}).shadowAction(&DecisionRecord{Action: ActionBlock, Origin: "scoring", Shadow: true})); outcome != OutcomeEnforced {
		t.Fatalf("live challenge dropped because the client also has a shadow block: applied %+v, outcome %s", a, outcome)
	}
}

// In shadow mode nothing is enforced, and the stronger action is reported.
func TestShadowDecisionReportedInShadowMode(t *testing.T) {
	cfg := testDefaults()
	e, _, log := gateEngine(t, cfg, false)
	e.SetStages([]Stage{
		StageFunc{N: "stored", F: func(context.Context, *RequestContext) (Action, error) {
			return Action{Kind: ActionBlock, Scenario: "stored", Shadow: true}, nil
		}},
		StageFunc{N: "scoring", F: func(context.Context, *RequestContext) (Action, error) { return Action{Kind: ActionChallenge}, nil }},
	})
	send(e.Handler(okHandler()), "203.0.113.9", "", "/")
	if a, outcome := log.last(); outcome != OutcomeShadow || a.Scenario != "stored" {
		t.Fatalf("%+v %s", a, outcome)
	}
}

func TestAllowlistedShadowDecisionCounted(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeShadow
	cfg.Allowlist.CIDRs = []string{"192.0.2.0/24"}
	_, g, _ := gateEngine(t, cfg, false)
	rc := &RequestContext{ReceivedAt: time.Now(), Client: identity.Client{IP: netip.MustParseAddr("192.0.2.5")}}
	g.Apply(rc, Action{Kind: ActionBlock, Scenario: "test/s", Shadow: true}) // a stored shadow decision
	rep, rates := g.Reporter.Snapshot(time.Now()), g.Breaker.Rates()
	if rep.WouldEnforce != 0 || rates.WindowWould != 0 {
		t.Fatalf("allowlisted client counted as would-be enforcement: report %d, breaker %d, outcome %s", rep.WouldEnforce, rates.WindowWould, rc.Rollout)
	}
}

// A new version of a feed that lists the clients that are blocked already adds
// nothing to the enforcement rate, so it must not be rejected for it.
func TestStagedFeedIsJudgedByWhatItAdds(t *testing.T) {
	for name, c := range map[string]struct {
		live  bool // detected without the staged version too
		clean bool
	}{"clients that are blocked already": {true, true}, "other clients": {false, false}} {
		cfg := testDefaults()
		cfg.Mode = config.ModeEnforce
		cfg.Rollback.MinRequests, cfg.Rollback.MaxBlockRate = 100, 0.05
		_, g, _ := gateEngine(t, cfg, false)
		since := time.Now()
		for i := range 1000 {
			rc := &RequestContext{ReceivedAt: time.Now(), Annotations: map[string]any{}, Client: identity.Client{IP: netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i%250))}}
			a := Action{}
			if i%25 == 0 { // 4%: too much for a new version, not for the live breaker
				a = Action{Kind: ActionBlock, Scenario: "feed/x@staged", Shadow: true, Staged: true}
				if c.live && i%50 == 0 {
					rc.live = Action{Kind: ActionTarpit, Scenario: "bindii/behaviour-score"}
				} else if c.live {
					a = Action{}
				}
			}
			g.Apply(rc, a)
		}
		if clean, why := g.Breaker.StagedClean([]string{"feed/x@staged"}, since); clean != c.clean {
			t.Errorf("%s: clean = %v, want %v (%s)", name, clean, c.clean, why)
		}
	}
}

// Clients remembered under a rule must be forgotten when it is removed,
// even if the reload that removed it failed at first.
func TestExemptionsForgottenAfterFailedReload(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Allowlist.ASNs = []uint32{64500}
	_, g, _ := gateEngine(t, cfg, false)
	ip := netip.MustParseAddr("203.0.113.9")
	request := func() string {
		rc := &RequestContext{ReceivedAt: time.Now(), Client: identity.Client{IP: ip, ASN: 64500}}
		g.Apply(rc, Action{Kind: ActionBlock, Scenario: "test/s"})
		return rc.Rollout
	}
	next := cfg
	next.Allowlist.VerifiedBots.Enabled = false
	next.Allowlist.ASNs = nil
	file := filepath.Join(t.TempDir(), "partners.txt")
	next.Allowlist.CIDRFiles = []string{file}
	g.Reload(&next) // fails: the file is missing, the old allowlist stays
	if o := request(); o != OutcomeAllowlisted {
		t.Fatalf("control: %s", o)
	}
	if err := os.WriteFile(file, []byte("198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.Reload(&next)
	if o := request(); o != OutcomeEnforced {
		t.Fatalf("control: ASN still allowlisted at L7: %s", o)
	}
	if g.dynamicallyAllowed(ip) {
		t.Fatal("L7 blocks the client, but bouncers still exempt it (remembered for 24h)")
	}
}

// Whatever the strongest action is, the client gets the strongest one that
// is not waived. Otherwise an operator's tarpit would stop applying as soon
// as the client behaved badly enough for scoring to ask for a block.
func TestGateAppliesStrongestActionThatIsNotWaived(t *testing.T) {
	kinds := []ActionKind{ActionAllow, ActionChallenge, ActionTarpit, ActionBlock}
	for _, mode := range []string{"shadow", "enforce", "forced shadow", "outside canary"} {
		for _, listed := range []bool{false, true} {
			cfg := testDefaults()
			cfg.Mode = config.ModeEnforce
			switch mode {
			case "shadow":
				cfg.Mode = config.ModeShadow
			case "outside canary":
				cfg.Mode = config.ModeCanary
				cfg.Rollout.CanaryPercent = 0
			}
			if listed {
				cfg.Allowlist.CIDRs = []string{"203.0.113.0/24"}
			}
			e, g, log := gateEngine(t, cfg, false)
			if mode == "forced shadow" {
				g.Breaker.Restore(rollout.State{Tripped: true, TrippedAt: time.Now(), Reason: "test"})
			}
			for _, flag := range []string{"manual", "always", "stored shadow"} {
				for _, stored := range kinds {
					for _, scored := range kinds {
						op := Action{Kind: stored, Reason: "stored", Manual: flag != "stored shadow", EnforceInShadow: flag == "always", Shadow: flag == "stored shadow"}
						if stored == ActionAllow {
							op = Action{}
						}
						e.SetStages([]Stage{
							StageFunc{N: "stored", F: func(context.Context, *RequestContext) (Action, error) { return op, nil }},
							StageFunc{N: "scoring", F: func(context.Context, *RequestContext) (Action, error) { return Action{Kind: scored}, nil }},
						})
						want := ActionAllow
						if flag == "always" || flag == "manual" && !listed && mode != "shadow" {
							want = stored
						}
						if mode == "enforce" && !listed {
							want = max(want, scored)
						}
						send(e.Handler(okHandler()), "203.0.113.9", "", "/")
						got, _ := log.last()
						if !got.Kind.Enforcing() || got.Shadow {
							got.Kind = ActionAllow
						}
						if got.Kind != want {
							t.Errorf("%s, allowlisted %v, %s %s, scoring %s: applied %s, want %s", mode, listed, flag, stored, scored, got.Kind, want)
						}
					}
				}
			}
		}
	}
}

// A failed allowlist reload changes none of the allowlist, so it keeps what
// is remembered; editing a rules file in place changes the rules.
func TestReloadForgetsExactlyWhenRulesChange(t *testing.T) {
	file := filepath.Join(t.TempDir(), "asns.txt")
	write := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("64500\n64501\n")
	cfg := testDefaults()
	cfg.Allowlist.ASNFiles = []string{file}
	cfg.Allowlist.VerifiedBots.Enabled = false // as gateEngine sets it
	_, g, _ := gateEngine(t, cfg, false)
	ip := netip.MustParseAddr("203.0.113.9")
	remember := func() {
		g.noteDynamic(ip)
		if !g.dynamicallyAllowed(ip) {
			t.Fatal("control: not remembered")
		}
	}
	remember()
	same := cfg
	g.Reload(&same)
	if !g.dynamicallyAllowed(ip) {
		t.Error("an unchanged allowlist forgot its clients")
	}
	broken := cfg
	broken.Allowlist.CIDRFiles = []string{filepath.Join(t.TempDir(), "missing.txt")}
	broken.Allowlist.VerifiedBots.Enabled = !cfg.Allowlist.VerifiedBots.Enabled
	before := g.bots.Load()
	g.Reload(&broken)
	if !g.dynamicallyAllowed(ip) || g.bots.Load() != before {
		t.Error("a failed reload changed part of the allowlist")
	}
	write("64500\n")
	g.Reload(&same)
	if g.dynamicallyAllowed(ip) {
		t.Error("clients still remembered after an ASN was removed from the file")
	}
}

// A client can be covered by a plain manual decision and a weaker
// always-enforced one. They are waived under different conditions, so both
// must survive a stronger action from scoring.
func TestGateFallsBackThroughOperatorDecisions(t *testing.T) {
	for mode, want := range map[string]ActionKind{config.ModeShadow: ActionChallenge, config.ModeCanary: ActionTarpit, "forced shadow": ActionTarpit, config.ModeEnforce: ActionBlock} {
		cfg := testDefaults()
		cfg.Mode = mode
		cfg.Rollout.CanaryPercent = 0
		if mode == "forced shadow" {
			cfg.Mode = config.ModeEnforce
		}
		e, g, log := gateEngine(t, cfg, false)
		if mode == "forced shadow" {
			g.Breaker.Restore(rollout.State{Tripped: true, TrippedAt: time.Now(), Reason: "test"})
		}
		var id any
		e.AddObserver(ObserverFunc(func(rc *RequestContext) { id = rc.Annotations[annotationDecisionID] }))
		e.SetStages([]Stage{
			StageFunc{N: "stored", F: func(_ context.Context, rc *RequestContext) (Action, error) {
				rec := DecisionRecord{ID: 1, Action: ActionTarpit, Origin: "manual"}
				rc.always = (&DecisionRecord{ID: 2, Action: ActionChallenge, Origin: "manual", EnforceInShadow: true}).action()
				rc.Annotations[annotationDecisionID] = rec.ID
				return rec.action(), nil
			}},
			StageFunc{N: "scoring", F: func(context.Context, *RequestContext) (Action, error) {
				return Action{Kind: ActionBlock, Scenario: "s"}, nil
			}},
		})
		send(e.Handler(okHandler()), "203.0.113.9", "", "/")
		if got, _ := log.last(); got.Kind != want || got.Shadow {
			t.Errorf("%s: applied %+v, want %s", mode, got, want)
		}
		if want == ActionChallenge && id != int64(2) {
			t.Errorf("%s: attributed to decision %v, want 2", mode, id)
		}
	}
}

// The rate of would-be enforcement must not depend on the mode, or a
// promotion from shadow would look like a spike.
func TestBreakerRateIndependentOfFallback(t *testing.T) {
	for _, mode := range []string{config.ModeShadow, config.ModeEnforce} {
		cfg := testDefaults()
		cfg.Mode = mode
		e, g, _ := gateEngine(t, cfg, false)
		e.SetStages([]Stage{
			StageFunc{N: "stored", F: func(context.Context, *RequestContext) (Action, error) {
				return Action{Kind: ActionBlock, Scenario: "feed", Shadow: true, Staged: true}, nil
			}},
			StageFunc{N: "scoring", F: func(context.Context, *RequestContext) (Action, error) {
				return Action{Kind: ActionChallenge, Scenario: "s"}, nil
			}},
		})
		send(e.Handler(okHandler()), "203.0.113.9", "", "/")
		if got := g.Breaker.Rates().WindowWould; got != 1 {
			t.Errorf("%s: %d requests counted, want 1", mode, got)
		}
	}
}

// Going to shadow mode must not make bouncers block, even for a moment, a
// client that only the outgoing allowlist covered: through a rule on
// something bouncers do not know (its ASN), or as an address when a
// decision is added during the reload.
func TestReloadToShadowNeverBlocksAtBouncers(t *testing.T) {
	shadow := testDefaults()
	shadow.Mode = config.ModeShadow
	shadow.Allowlist.VerifiedBots.Enabled = false
	enforce := shadow
	enforce.Mode = config.ModeEnforce
	enforce.Allowlist.ASNs = []uint32{64500}
	enforce.Allowlist.CIDRs = []string{"198.51.100.0/24"}
	_, g, _ := gateEngine(t, enforce, false)
	store := decision.NewStore(decision.Options{})
	g.followStore(store)
	ip := netip.MustParseAddr("203.0.113.9")
	addManual(t, store, ip.String(), "block", false)

	var reloading atomic.Bool
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // a bouncer
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			before := reloading.Load()
			list, _ := store.Snapshot(decision.Filter{})
			if before && reloading.Load() && len(list) > 0 {
				t.Errorf("a bouncer sees %s %s", list[0].Action, list[0].Value)
				return
			}
		}
	}()
	go func() { // an operator
		defer wg.Done()
		now := time.Now()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			d, err := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: fmt.Sprintf("198.51.100.%d", i%250+1),
				Action: "block", Origin: decision.OriginManual, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = store.Delete(context.Background(), d.ID)
		}
	}()
	for range 300 {
		// L7 lets the client through and remembers its address.
		g.Apply(&RequestContext{ReceivedAt: time.Now(), Client: identity.Client{IP: ip, ASN: 64500}}, Action{Kind: ActionBlock, Scenario: "test/s"})
		for { // until the bouncers know
			if list, _ := store.Snapshot(decision.Filter{}); len(list) == 0 {
				break
			}
			time.Sleep(100 * time.Microsecond)
		}
		reloading.Store(true)
		g.Reload(&shadow)
		time.Sleep(100 * time.Microsecond) // what the reload started
		reloading.Store(false)
		g.Reload(&enforce)
	}
	close(stop)
	wg.Wait()
}

// One client that goes on after it is stopped is no reason to stop protecting
// everybody else from it, and neither are a few. That many visitors would be
// stopped is one.
func TestLoudClientsDoNotSwitchProtectionOff(t *testing.T) {
	for name, c := range map[string]struct {
		stopped, each int    // clients, and requests of each
		from          string // address of a client
		want          bool
	}{
		"nobody":                       {0, 0, "203.0.113.%d", false},
		"one attacker who goes on":     {1, 5000, "203.0.113.%d", false},
		"five attackers who go on":     {5, 1000, "203.0.113.%d", false},
		"a tenth of the visitors":      {20, 6, "203.0.113.%d", true},
		"a tenth who load pages again": {20, 30, "203.0.113.%d", true},
		"one home with 256 networks":   {256, 20, "2001:db8:7:1%02x::1", false},
		"a tenth who have IPv6":        {20, 30, "2001:db8:%x::1", true},
		// server.trusted_proxies is not set, so that everybody has one address.
		"everybody behind a load balancer":     {1, 500, "10.0.0.%d", true},
		"everybody behind one on this machine": {1, 500, "127.0.0.%d", true},
		"one attacker in the internal network": {1, 5000, "10.1.0.%d", false},
	} {
		cfg := testDefaults()
		cfg.Mode = config.ModeEnforce
		e, g, _ := gateEngine(t, cfg, false)
		h := e.Handler(okHandler())
		for i := range 200 { // visitors
			for range 10 {
				send(h, fmt.Sprintf("198.51.100.%d", i), "", "/")
			}
		}
		for i := range c.each {
			for n := range c.stopped {
				if got := send(h, fmt.Sprintf(c.from, n), "block", "/"); got != http.StatusForbidden && i < 2 {
					t.Fatalf("%s: not stopped: %d", name, got)
				}
			}
		}
		last := time.Now()
		if g.tick(&last); g.ForcedShadow() != c.want {
			t.Errorf("%s: protection is off: %t (%+v)", name, g.ForcedShadow(), g.Breaker.Rates())
		}
	}
}
