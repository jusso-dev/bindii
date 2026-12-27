package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/scoring"
)

func deceptionConfig(t *testing.T, upstream, mode string) config.Config {
	cfg := scoringConfig(t, upstream, mode)
	cfg.Server.TrustedProxies = []string{"127.0.0.1"} // tests choose the client IP with X-Forwarded-For
	cfg.Tarpit.DripInterval = config.Duration(100 * time.Millisecond)
	cfg.Tarpit.MaxDuration = config.Duration(300 * time.Millisecond)
	cfg.Scenarios.Dirs, cfg.Scenarios.FeedDirs = nil, nil
	return cfg
}

func getAs(t *testing.T, base, path, ip string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+path, nil)
	req.Header.Set("X-Forwarded-For", ip)
	// A distinct user agent per client IP gives each test client its own
	// correlation key, as distinct real clients would have.
	req.Header.Set("User-Agent", "agent-"+ip+"/1.0")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(b)
}

func TestDecoyCanaryAndDecisionsThroughProxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()

	code, body := getAs(t, base, "/.env", "203.0.113.10", nil)
	if code != 200 || !strings.Contains(body, "AWS_ACCESS_KEY_ID") {
		t.Fatalf("decoy: %d %q", code, body)
	}
	canaries := srv.Deception().Svc.Canaries.Find(body)
	if len(canaries) == 0 {
		t.Fatal("no canary in decoy")
	}
	// The same IP is now tarpitted (decision from the decoy hit).
	start := time.Now()
	code, body = getAs(t, base, "/", "203.0.113.10", nil)
	if strings.Contains(body, "real app") || time.Since(start) < 250*time.Millisecond {
		t.Fatalf("follow-up not tarpitted: %d %q in %s", code, body, time.Since(start))
	}
	// A different IP is unaffected.
	if _, body = getAs(t, base, "/", "198.51.100.20", nil); body != "real app" {
		t.Fatalf("other client affected: %q", body)
	}
	// Canary reuse from another IP links it and creates a decision.
	_, body = getAs(t, base, "/api/login", "198.51.100.30", map[string]string{"Authorization": "Bearer sk-proj-" + canaries[0]})
	if strings.Contains(body, "real app") {
		t.Fatal("canary reuse not acted on")
	}
	if _, body = getAs(t, base, "/", "198.51.100.30", nil); strings.Contains(body, "real app") {
		t.Fatal("canary reuser not tarpitted afterwards")
	}
	st := srv.Deception().Svc.Stats()
	if st.DecoyHits["/.env"] != 1 || st.CanaryReuse != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestDecoyInShadowMode(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	// Decoys are still served in shadow mode (serving fake content blocks
	// no one), but the follow-up decision is not enforced.
	if code, body := getAs(t, base, "/.env", "203.0.113.11", nil); code != 200 || !strings.Contains(body, "DATABASE_URL") {
		t.Fatalf("shadow decoy: %d", code)
	}
	if _, body := getAs(t, base, "/", "203.0.113.11", nil); body != "real app" {
		t.Fatalf("shadow mode enforced a decision: %q", body)
	}
	cfg.Deception.ShadowServeDecoys = false
	srv.reload(&cfg)
	// With shadow_serve_decoys off, shadow mode passes decoy paths to the
	// upstream as usual.
	if _, body := getAs(t, base, "/.env", "203.0.113.12", nil); body != "real app" {
		t.Fatalf("shadow_serve_decoys false: %q", body)
	}
	// Switching to enforce must not act on deception decisions made while in
	// shadow. (Behavioural scoring is switched off here: its decoy history
	// is mode-independent and decays within a minute.)
	cfg.Scoring.Enabled = false
	cfg.Mode = config.ModeEnforce
	srv.reload(&cfg)
	srv.Engine().Apply(SettingsFromConfig(&cfg))
	srv.Scoring().Apply(&cfg)
	rec, ok := srv.Deception().Decisions().Lookup(clientFor("203.0.113.11"), "", time.Now(), decision.Skip{})
	if !ok || !rec.Shadow {
		t.Fatalf("decoy hit in shadow mode created %+v", rec)
	}
	_, body := getAs(t, base, "/", "203.0.113.11", nil)
	if body != "real app" {
		t.Fatalf("decision created in shadow mode was enforced after switching to enforce: %q", body)
	}
}

func TestUpstreamConflictCheckAtStartup(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-login.php" {
			_, _ = io.WriteString(w, "real wordpress")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	if _, body := getAs(t, base, "/wp-login.php", "203.0.113.13", nil); body != "real wordpress" {
		t.Fatalf("decoy shadowed a real route: %q", body)
	}
}

func TestScenarioMatchBecomesDecision(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.Enabled = false
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	getAs(t, base, "/backup.zip", "203.0.113.14", nil) // secret-file-recon (generic file, 404)
	deadline := time.Now().Add(5 * time.Second)
	for {
		start := time.Now()
		code, _ := getAs(t, base, "/", "203.0.113.14", nil)
		if code == http.StatusOK && time.Since(start) > 250*time.Millisecond {
			return // tarpitted by the scenario decision, as the application answers 404
		}
		if time.Now().After(deadline) {
			t.Fatal("scenario match did not become a decision")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestTarpitDoesNotHurtNormalTraffic(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Tarpit.MaxDuration = config.Duration(10 * time.Second)
	cfg.Tarpit.MaxConnectionsPerIP = 50
	srv, _ := startServer(t, cfg)
	addr := srv.Addrs()[0].String()
	getAs(t, "http://"+addr, "/.env", "203.0.113.15", nil)
	var held []net.Conn
	for i := 0; i < 30; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.15\r\nUser-Agent: agent-203.0.113.15/1.0\r\n\r\n")
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	for i := 0; i < 20; i++ {
		if _, body := getAs(t, "http://"+addr, "/", "198.51.100.40", nil); body != "real app" {
			t.Fatal("normal client affected")
		}
	}
	if per := time.Since(start) / 20; per > 100*time.Millisecond {
		t.Fatalf("normal latency %s with 30 tarpitted connections", per)
	}
}

// TestDecoyDecisionFollowsCorrelationKey: a client that hits a decoy and
// then rotates IP keeps the same fingerprint, so the decision on its
// correlation key follows it.
func TestDecoyDecisionFollowsCorrelationKey(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	ua := map[string]string{"User-Agent": "rotating-agent/2.0"}
	getAs(t, base, "/.git/config", "203.0.113.16", ua)
	if _, body := getAs(t, base, "/", "192.0.2.77", ua); strings.Contains(body, "real app") {
		t.Fatal("decision did not follow the correlation key to a new IP")
	}
}

func TestFlaggedClientTarpittedOnDecoyPathsToo(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	getAs(t, base, "/.env", "203.0.113.20", nil)
	before := srv.Deception().Svc.Canaries.Len()
	for i := 0; i < 3; i++ {
		start := time.Now()
		_, body := getAs(t, base, "/.env", "203.0.113.20", nil)
		if strings.Contains(body, "DATABASE_URL") || time.Since(start) < 250*time.Millisecond {
			t.Fatal("flagged client got a fresh decoy instead of the tarpit")
		}
	}
	if srv.Deception().Svc.Canaries.Len() != before {
		t.Fatal("flagged client kept minting canaries")
	}
}

func TestMCPCursorPagingIsNotCanaryReuse(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow) // shadow: no tarpit on the follow-up
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	_, body := getAs(t, base, "/mcp", "203.0.113.21", nil)
	cs := srv.Deception().Svc.Canaries.Find(body)
	if len(cs) == 0 {
		t.Fatal("no cursor canary")
	}
	getAs(t, base, "/mcp?cursor="+cs[0], "203.0.113.21", nil)
	if n := srv.Deception().Svc.Stats().CanaryReuse; n != 0 {
		t.Fatalf("the same client paging its own cursor counted as reuse (%d)", n)
	}
	getAs(t, base, "/mcp?cursor="+cs[0], "198.51.100.99", nil)
	if n := srv.Deception().Svc.Stats().CanaryReuse; n != 1 {
		t.Fatalf("cursor replayed from another client not detected (%d)", n)
	}
}

// The decoy .git/config names a deploy user and its password in a URL, and
// git sends those as basic authentication, which is base64.
func TestCanaryAsBasicAuthPasswordIsReuse(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer up.Close()
	srv, _ := startServer(t, deceptionConfig(t, up.URL, config.ModeShadow))
	base := "http://" + srv.Addrs()[0].String()
	_, body := getAs(t, base, "/.git/config", "203.0.113.22", nil)
	cs := srv.Deception().Svc.Canaries.Find(body)
	if len(cs) != 1 {
		t.Fatalf("canaries in the decoy: %d", len(cs))
	}
	auth := func(user, password string) map[string]string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.SetBasicAuth(user, password)
		return map[string]string{"Authorization": r.Header.Get("Authorization")}
	}
	reuse := func() uint64 { return srv.Deception().Svc.Stats().CanaryReuse }
	getAs(t, base, "/platform/app.git/info/refs", "198.51.100.41", auth("deploy-bot", "a password of their own"))
	if n := reuse(); n != 0 {
		t.Fatalf("an ordinary password counted as reuse (%d)", n)
	}
	getAs(t, base, "/platform/app.git/info/refs", "198.51.100.42", auth("deploy-bot", cs[0]))
	if n := reuse(); n != 1 {
		t.Fatalf("the password used by another client: %d reuses, want 1", n)
	}
	getAs(t, base, "/", "198.51.100.43", auth(cs[0], "")) // tokens are often sent as the user name
	if n := reuse(); n != 2 {
		t.Fatalf("the password used as a user name: %d reuses, want 2", n)
	}
}

// A client that was given canaries of its own is still caught with one
// that was given to another client.
func TestOwnCanaryDoesNotHideAnother(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer up.Close()
	srv, _ := startServer(t, deceptionConfig(t, up.URL, config.ModeShadow))
	base := "http://" + srv.Addrs()[0].String()
	cursor := func(ip string) string {
		_, body := getAs(t, base, "/mcp", ip, nil)
		cs := srv.Deception().Svc.Canaries.Find(body)
		if len(cs) == 0 {
			t.Fatal("no cursor canary")
		}
		return cs[0]
	}
	own, other := cursor("203.0.113.23"), cursor("203.0.113.24")
	getAs(t, base, "/mcp?cursor="+own+"&access_token="+other, "203.0.113.23", nil)
	if n := srv.Deception().Svc.Stats().CanaryReuse; n != 1 {
		t.Fatalf("%d reuses, want 1", n)
	}
}

func TestDeceptionMetricsExposed(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	getAs(t, "http://"+srv.Addrs()[0].String(), "/.env", "203.0.113.22", nil)
	var b strings.Builder
	if err := observe.Default.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{`bindii_decoy_hits_total{decoy="/.env"} `, "bindii_tarpit_active_connections ", "bindii_tarpit_seconds_total ", "bindii_canary_reuse_total "} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in metrics", want)
		}
	}
}

func clientFor(ip string) identity.Client {
	a := netip.MustParseAddr(ip)
	return identity.Client{IP: a, Prefix: identity.DefaultPrefix(a)}
}

func TestReloadKeepsProbeResults(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-login.php" {
			_, _ = io.WriteString(w, "real wordpress")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	cfg2 := cfg
	cfg2.Logging.Level = "debug" // an unrelated change
	srv.reload(&cfg2)
	if _, body := getAs(t, base, "/wp-login.php", "203.0.113.30", nil); body != "real wordpress" {
		t.Fatalf("reload re-enabled a decoy over a real route: %q", body)
	}
}

func TestShadowThenEnforceStillCatchesDecoyHits(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	cfg.Scoring.Enabled = false
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	getAs(t, base, "/.env", "203.0.113.31", nil)
	// Still in shadow: the second decoy request gets the decoy, not the app.
	if _, body := getAs(t, base, "/.env", "203.0.113.31", nil); !strings.Contains(body, "DATABASE_URL") {
		t.Fatalf("shadow decision hid the decoy: %q", body)
	}
	cfg.Mode = config.ModeEnforce
	srv.reload(&cfg)
	srv.Engine().Apply(SettingsFromConfig(&cfg))
	srv.Scoring().Apply(&cfg)
	getAs(t, base, "/.env", "203.0.113.31", nil) // a new hit, now enforced
	start := time.Now()
	if _, body := getAs(t, base, "/", "203.0.113.31", nil); strings.Contains(body, "real app") || time.Since(start) < 250*time.Millisecond {
		t.Fatal("decoy hit after switching to enforce was not acted on")
	}
}

func TestEnforcingDecisionOutranksShadow(t *testing.T) {
	l := NewMemoryDecisions(100)
	c := clientFor("203.0.113.32")
	c.CorrelationKey = "k1"
	now := time.Now()
	l.Put(DecisionRecord{Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.32"}, Action: ActionBlock, Origin: "decoy", Shadow: true, Expires: now.Add(time.Hour)})
	l.Put(DecisionRecord{Key: scoring.Key{Kind: scoring.KeyCorrelation, Val: "k1"}, Action: ActionTarpit, Origin: "decoy", Expires: now.Add(time.Hour)})
	rec, ok := l.Lookup(c, "", now, decision.Skip{})
	if !ok || rec.Shadow || rec.Action != ActionTarpit {
		t.Fatalf("got %+v", rec)
	}
}

func TestDecoyHitReachesScoring(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	srv, _ := startServer(t, cfg)
	rec := &scoreRecorder{}
	srv.Engine().AddObserver(rec)
	getAs(t, "http://"+srv.Addrs()[0].String(), "/.env", "203.0.113.40", nil)
	waitFor(t, func() bool { s, _, n := rec.last(); return n > 0 && s >= cfg.Scoring.Weights.DecoyHit })
}

func TestPendingDecoysStayDisabledUntilProbed(t *testing.T) {
	// An upstream that is unreachable: decoys must not go live.
	cfg := deceptionConfig(t, "http://127.0.0.1:1", config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	srv, _ := startServer(t, cfg)
	m := srv.Deception().Svc.Decoys()
	for _, d := range m {
		if off, _ := d.Disabled(); !off {
			t.Fatalf("decoy %s live before the conflict check passed", d.Path)
		}
	}
}

func TestDecoysEnableAfterProbeClears(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	i := 0
	waitFor(t, func() bool {
		i++ // a fresh client each try: a decoy hit tarpits the client after it
		_, body := getAs(t, base, "/.env", fmt.Sprintf("203.0.113.%d", 100+i), nil)
		return strings.Contains(body, "DATABASE_URL")
	})
}

func TestCorrelationDecisionCapped(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.HitAction = "block"
	srv, _ := startServer(t, cfg)
	ua := map[string]string{"User-Agent": "popular-browser/1.0"}
	getAs(t, "http://"+srv.Addrs()[0].String(), "/.env", "203.0.113.42", ua)
	c := clientFor("192.0.2.200")
	for _, d := range mustList(t, srv.Deception().DecisionStore()) {
		if d.Scope == decision.ScopeCorrelation {
			c.CorrelationKey = d.Value
		}
	}
	rec, ok := srv.Deception().Decisions().Lookup(c, "", time.Now(), decision.Skip{})
	// Others may have the fingerprint: they can pass a challenge.
	if !ok || rec.Action != ActionChallenge || time.Until(rec.Expires) > time.Hour+time.Minute {
		t.Fatalf("correlation-only decision not capped: %+v", rec)
	}
	if rec, ok := srv.Deception().Decisions().Lookup(clientFor("203.0.113.42"), "", time.Now(), decision.Skip{}); !ok || rec.Action != ActionBlock {
		t.Fatalf("the address that hit the decoy: %+v", rec)
	}
}

func TestSessionScopedScenarioDecisionEnforced(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	sess := srv.Scoring().Engine.SessionKey("Bearer abc")
	srv.Deception().Matched(scenarioMatchForSession(sess))
	if _, body := getAs(t, "http://"+srv.Addrs()[0].String(), "/", "198.51.100.77", map[string]string{"Authorization": "Bearer abc"}); strings.Contains(body, "real app") {
		t.Fatal("session-scoped decision not enforced")
	}
}

func mustList(t *testing.T, s *decision.Store) []decision.Decision {
	t.Helper()
	l, err := s.List(context.Background(), decision.Filter{IncludeShadow: true})
	if err != nil {
		t.Fatal(err)
	}
	return l
}
