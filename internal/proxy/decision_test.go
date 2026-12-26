package proxy

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/rollout"
)

func addManual(t *testing.T, s *decision.Store, ip, action string, eis bool) decision.Decision {
	t.Helper()
	now := time.Now()
	d, err := s.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: ip, Action: action, Origin: decision.OriginManual,
		EnforceInShadow: eis, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDecisionStoreDrivesL7Actions(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	store := srv.Deception().DecisionStore()

	addManual(t, store, "203.0.113.60", "block", false)
	if code, body := getAs(t, base, "/", "203.0.113.60", nil); code != http.StatusForbidden || strings.Contains(body, "real app") {
		t.Fatalf("block: %d %q", code, body)
	}
	if code, body := getAs(t, base, "/", "203.0.113.61", nil); code != http.StatusOK || body != "real app" {
		t.Fatalf("other client: %d", code)
	}
	// Decisions survive a restart (persisted in SQLite).
	if err := srv.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv2, _ := startServer(t, cfg)
	if code, _ := getAs(t, "http://"+srv2.Addrs()[0].String(), "/", "203.0.113.60", nil); code != http.StatusForbidden {
		t.Fatalf("decision lost across restart: %d", code)
	}
}

// A stored block must hold however slow a client makes inspection. The
// budget here is so small that every request overruns it, in the first
// stage; the handler is served directly, as embedded middleware is, so
// headers up to Go's default 1 MB arrive.
func TestStoredBlockHoldsWhenInspectionOverruns(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	addManual(t, srv.Deception().DecisionStore(), "203.0.113.60", "block", false)
	st := srv.Engine().Settings()
	st.Budget = time.Nanosecond
	srv.Engine().Apply(st)
	app := httptest.NewServer(srv.Engine().Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") })))
	defer app.Close()

	big := strings.Repeat("a&", 400<<10)
	for name, c := range map[string]struct {
		path, body string
		hdr        map[string]string
	}{
		"plain":         {path: "/"},
		"query":         {path: "/?" + big},
		"path":          {path: "/" + strings.Repeat("%2e/", 200<<10)},
		"authorization": {path: "/", hdr: map[string]string{"Authorization": "Bearer " + big}},
		"cookie":        {path: "/", hdr: map[string]string{"Cookie": "s=" + strings.Repeat("a", 800<<10)}},
		"body":          {path: "/", body: big},
	} {
		t.Run(name, func(t *testing.T) {
			before := srv.Engine().Stats().BudgetExceeded
			for ip, want := range map[string]int{"203.0.113.60": http.StatusForbidden, "203.0.113.61": http.StatusOK} {
				req, err := http.NewRequest(http.MethodPost, app.URL+c.path, strings.NewReader(c.body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("X-Forwarded-For", ip)
				req.Header.Set("User-Agent", "agent-"+ip)
				for k, v := range c.hdr {
					req.Header.Set(k, v)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != want {
					t.Errorf("%s got %d, want %d", ip, resp.StatusCode, want)
				}
			}
			if got := srv.Engine().Stats().BudgetExceeded - before; got != 2 {
				t.Errorf("%d of 2 requests overran the budget", got)
			}
		})
	}
}

func TestManualEnforceInShadow(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	store := srv.Deception().DecisionStore()
	addManual(t, store, "203.0.113.70", "block", false)
	addManual(t, store, "203.0.113.71", "block", true)
	if code, _ := getAs(t, base, "/", "203.0.113.70", nil); code != http.StatusOK {
		t.Fatalf("shadow mode enforced a plain manual decision: %d", code)
	}
	if code, _ := getAs(t, base, "/", "203.0.113.71", nil); code != http.StatusForbidden {
		t.Fatalf("enforce_in_shadow not enforced: %d", code)
	}
	// Bouncers see only the enforce_in_shadow decision in shadow mode.
	snap, _ := store.Snapshot(decision.Filter{})
	if len(snap) != 1 || snap[0].Value != "203.0.113.71" {
		t.Fatalf("bouncer view in shadow mode: %+v", snap)
	}
}

func solve(nonce string, difficulty int) string {
	for i := 0; ; i++ {
		c := strconv.Itoa(i)
		sum := sha256.Sum256([]byte(nonce + ":" + c))
		if leadingZeroBits(sum[:]) >= difficulty {
			return c
		}
	}
}

func TestChallengeFlow(t *testing.T) {
	cfg := testDefaults()
	cfg.Challenge.Difficulty = 8
	ch := NewChallenger([]byte("0123456789abcdef0123456789abcdef"), &cfg)
	cl := identity.Client{IP: netip.MustParseAddr("203.0.113.80"), CorrelationKey: "c1"}
	r := httptest.NewRequest("GET", "http://x/account?tab=1", nil)
	w := httptest.NewRecorder()
	ch.ServeChallenge(w, r, cl)
	body := w.Body.String()
	if w.Code != http.StatusForbidden || !strings.Contains(body, `name="nonce"`) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "sha256-") {
		t.Fatalf("challenge page: %d %s", w.Code, body)
	}
	if !strings.Contains(body, "<noscript>") || !strings.Contains(body, `role="status"`) {
		t.Fatal("accessibility affordances missing")
	}
	i := strings.Index(body, `name="nonce" value="`) + len(`name="nonce" value="`)
	nonce := body[i : i+strings.IndexByte(body[i:], '"')]
	post := func(c identity.Client, n, counter, ret string) *httptest.ResponseRecorder {
		form := url.Values{"nonce": {n}, "counter": {counter}, "return": {ret}}
		r := httptest.NewRequest("POST", challengePath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		ch.HandleSolution(w, r, c, true)
		return w
	}
	// Wrong answer, or a nonce issued to someone else, is refused.
	if w := post(cl, nonce, "0", "/"); w.Code != http.StatusForbidden && solve(nonce, 8) != "0" {
		t.Fatalf("wrong counter: %d", w.Code)
	}
	other := identity.Client{IP: netip.MustParseAddr("203.0.113.81")}
	if w := post(other, nonce, solve(nonce, 8), "/"); w.Code != http.StatusForbidden {
		t.Fatalf("nonce bound to another client accepted: %d", w.Code)
	}
	w = post(cl, nonce, solve(nonce, 8), "//evil.example/")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("solution: %d %q (open redirect must fall back to /)", w.Code, w.Header().Get("Location"))
	}
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie flags: %+v", cookie)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(cookie)
	if !ch.Passed(req, cl) || ch.Passed(req, other) {
		t.Fatal("pass must be valid for the solving client only")
	}
}

// A fingerprint becomes common, and stops being it, while its owners hold a
// pass or are solving a challenge. They are not asked again for that.
func TestPassOutlivesPopularity(t *testing.T) {
	cfg := config.Defaults()
	cfg.Challenge.Difficulty = 4
	ch := NewChallenger([]byte("0123456789abcdef0123456789abcdef"), &cfg)
	client := func(ip, key string, common bool) identity.Client {
		c := clientFor(ip)
		c.CorrelationKey, c.CommonKey = key, common
		return c
	}
	for _, common := range []bool{false, true} {
		owner := client("203.0.113.60", "k1", common)
		nonce := ch.nonce(owner, 4)
		counter := 0
		for !ch.verify(owner, nonce, strconv.Itoa(counter)) {
			counter++
		}
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(ch.passCookie(owner, false))
		later := client("203.0.113.60", "k1", !common)
		if !ch.verify(later, nonce, strconv.Itoa(counter)) {
			t.Errorf("common %t, then %t: the solution is refused", common, !common)
		}
		if !ch.Passed(r, owner) || !ch.Passed(r, later) {
			t.Errorf("common %t, then %t: the pass is refused", common, !common)
		}
		if ch.Passed(r, client("203.0.113.61", "k1", common)) {
			t.Errorf("common %t: the pass is good for another address", common)
		}
		script := client("203.0.113.60", "k1", common)
		script.UserAgent = "python-requests/2.32"
		if ch.Passed(r, script) {
			t.Error("the pass is good for a script at the same address")
		}
	}
}

// After the challenge the visitor gets the page they asked for, at exactly the
// address they asked for it, and never one on another site.
func TestChallengeReturnsToTheSameAddress(t *testing.T) {
	cfg := testDefaults()
	cfg.Challenge.Difficulty = 1
	ch := NewChallenger([]byte("0123456789abcdef0123456789abcdef"), &cfg)
	c := identity.Client{IP: netip.MustParseAddr("203.0.113.9")}
	for ret, want := range map[string]string{
		"/account?next=%2Fa%2F..%2Fb&x=1":         "/account?next=%2Fa%2F..%2Fb&x=1",
		"/img/w=200/https://images.example/a.png": "/img/w=200/https://images.example/a.png",
		"/files/a%2Fb/":                           "/files/a%2Fb/",
		"/docs//index.html":                       "/docs//index.html",
		"/?":                                      "/?",
		"//evil.example/":                         "/",
		"/\\evil.example/":                        "/",
		"/\t/evil.example/":                       "/",
		"https://evil.example/":                   "/",
		"":                                        "/",
		"/x\r\nSet-Cookie: a=b":                   "/",
		"/caf\u00e9":                              "/caf%C3%A9",
	} {
		nonce, counter := ch.nonce(c, 1), 0
		for !ch.verify(c, nonce, strconv.Itoa(counter)) {
			counter++
		}
		form := url.Values{"nonce": {nonce}, "counter": {strconv.Itoa(counter)}, "return": {ret}}
		r := httptest.NewRequest(http.MethodPost, challengePath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		ch.HandleSolution(w, r, c, true)
		if got := w.Header().Get("Location"); w.Code != http.StatusSeeOther || got != want {
			t.Errorf("return %q: %d to %q, want %q", ret, w.Code, got, want)
		}
	}
}

// A script on a page that is open gets the challenge for its data, too, and has
// to be able to tell it from an answer of the application.
func TestChallengeIsMarkedForScripts(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	addManual(t, srv.Deception().DecisionStore(), "203.0.113.90", "challenge", false)
	addManual(t, srv.Deception().DecisionStore(), "203.0.113.91", "block", false)
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		for ip, want := range map[string]string{"203.0.113.90": "required", "203.0.113.91": "", "203.0.113.92": ""} {
			req, _ := http.NewRequest(method, "http://"+srv.Addrs()[0].String()+"/api/data", nil)
			req.Header.Set("X-Forwarded-For", ip)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if got := resp.Header.Get("Bindii-Challenge"); resp.StatusCode != http.StatusForbidden || got != want {
				t.Errorf("%s from %s: %d, %q, want %q", method, ip, resp.StatusCode, got, want)
			}
		}
	}
}

func TestChallengeThroughProxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Challenge.Difficulty = 8
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	addManual(t, srv.Deception().DecisionStore(), "203.0.113.90", "challenge", false)
	code, body := getAs(t, base, "/page", "203.0.113.90", nil)
	if code != http.StatusForbidden || !strings.Contains(body, "Checking your browser") {
		t.Fatalf("challenge not served: %d", code)
	}
}

func TestForcedShadowHidesAutomaticDecisionsFromBouncers(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	e, g, _ := gateEngine(t, cfg, false)
	_ = e
	store := decision.NewStore(decision.Options{})
	g.followStore(store)
	now := time.Now()
	_, _ = store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.5", Action: "block", Origin: "scenario", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	addManual(t, store, "203.0.113.6", "block", false)
	if snap, _ := store.Snapshot(decision.Filter{}); len(snap) != 2 {
		t.Fatalf("enforce: %d", len(snap))
	}
	g.Breaker.Restore(rollbackState(true))
	g.syncStore()
	if snap, _ := store.Snapshot(decision.Filter{}); len(snap) != 1 || snap[0].Origin != "manual" {
		t.Fatalf("forced shadow: %+v", snap)
	}
	// Allowlisted IPs get shadow automatic decisions.
	cfg.Allowlist.CIDRs = []string{"192.0.2.0/24"}
	g.Reload(&cfg)
	d, _ := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "192.0.2.4", Action: "block", Origin: "decoy", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if !d.Exempt || d.Shadow {
		t.Fatal("decision on an allowlisted IP must be exempt (withheld from bouncers) but not shadow")
	}
	// A CIDR covering the allowlisted network stays enforced at L7 for
	// everyone else, and is withheld from bouncers.
	c, _ := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeCIDR, Value: "192.0.0.0/16", Action: "block", Origin: "scenario", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if c.Exempt || c.Shadow || len(c.Except) != 1 || c.Except[0] != "192.0.2.0/24" {
		t.Fatalf("cidr overlapping an allowlist must reach bouncers with the allowlisted network excepted: %+v", c)
	}
	inner, _ := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeCIDR, Value: "192.0.2.128/25", Action: "block", Origin: "scenario", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if !inner.Exempt {
		t.Fatalf("cidr inside an allowlisted network must be exempt: %+v", inner)
	}
}

func TestASNAndDynamicAllowlistReachBouncers(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Allowlist.ASNs = []uint32{64500}
	e, g, _ := gateEngine(t, cfg, false)
	store := decision.NewStore(decision.Options{})
	g.followStore(store)
	now := time.Now()
	ctx := context.Background()
	d, _ := store.Add(ctx, decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.50", Action: "block", Origin: "scenario", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	c, _ := store.Add(ctx, decision.Decision{Scope: decision.ScopeCIDR, Value: "203.0.113.0/24", Action: "block", Origin: "feed", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if d.Exempt || len(c.Except) != 0 {
		t.Fatal("not yet known to be allowlisted")
	}
	// The gate sees the client come from an allowlisted ASN.
	e.SetResolver(func(r *http.Request) identity.Client {
		return identity.Client{IP: netip.MustParseAddr("203.0.113.50"), ASN: 64500, IPSource: identity.SourceRemoteAddr}
	})
	send(e.Handler(okHandler()), "203.0.113.50", "block", "/")
	waitFor(t, func() bool {
		x, _ := store.Get(d.ID)
		y, _ := store.Get(c.ID)
		return x.Exempt && len(y.Except) == 1 && y.Except[0] == "203.0.113.50/32"
	})
	// The dynamic entry lapses; the decisions reach bouncers again.
	g.sweepDynamicAt(now.Add(25 * time.Hour))
	x, _ := store.Get(d.ID)
	y, _ := store.Get(c.ID)
	if x.Exempt || len(y.Except) != 0 {
		t.Fatalf("lapsed dynamic allowlist entry still exempt: %+v %+v", x, y)
	}
}

func TestRememberedAllowlistSurvivesRestart(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Allowlist.UserAgents = []config.UAAllow{{Match: "Monitor/*", CIDRs: []string{"198.51.100.0/24"}}}
	e, g, _ := gateEngine(t, cfg, true)
	store := decision.NewStore(decision.Options{})
	g.followStore(store)
	now := time.Now()
	d, _ := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "198.51.100.7", Action: "block", Origin: "decoy", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	// A user-agent-from-network match at L7 is remembered for bouncers.
	r := httptest.NewRequest("GET", "http://x/", nil)
	r.Header.Set("X-Test-IP", "198.51.100.7")
	r.Header.Set("X-Test-Action", "block")
	r.Header.Set("User-Agent", "Monitor/2")
	e.Handler(okHandler()).ServeHTTP(httptest.NewRecorder(), r)
	waitFor(t, func() bool { x, _ := store.Get(d.ID); return x.Exempt })
	g.save()
	// A new gate over the same state restores the remembered address, so
	// the restored decision stays exempt.
	_, g2, _ := gateEngine(t, cfg, true)
	store2 := decision.NewStore(decision.Options{Initial: []decision.Decision{d}, NextID: d.ID + 1})
	g2.followStore(store2)
	if x, _ := store2.Get(d.ID); !x.Exempt {
		t.Fatal("remembered allowlist address lost across restart")
	}
	// Changing the user agent rules forgets remembered verdicts.
	cfg.Allowlist.UserAgents = nil
	g2.Reload(&cfg)
	waitFor(t, func() bool { x, _ := store2.Get(d.ID); return !x.Exempt })
}

func TestCIDRAllowlistRemovalIsImmediate(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Allowlist.CIDRs = []string{"203.0.113.0/24"}
	e, g, _ := gateEngine(t, cfg, false)
	store := decision.NewStore(decision.Options{})
	g.followStore(store)
	now := time.Now()
	d, _ := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.9", Action: "block", Origin: "scenario", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	send(e.Handler(okHandler()), "203.0.113.9", "block", "/")
	if x, _ := store.Get(d.ID); !x.Exempt {
		t.Fatal("allowlisted cidr not exempt")
	}
	cfg.Allowlist.CIDRs = nil
	g.Reload(&cfg)
	if x, _ := store.Get(d.ID); x.Exempt {
		t.Fatal("removing a cidr from the allowlist must reach bouncers at once")
	}
}

func rollbackState(tripped bool) rollout.State {
	return rollout.State{Tripped: tripped, TrippedAt: time.Now()}
}

// Blocking a wider range must not switch off an address that is always
// blocked, whatever the mode and allowlist.
func TestEnforceInShadowSurvivesWiderManualBlock(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	for _, mode := range []string{config.ModeShadow, config.ModeEnforce} {
		t.Run(mode, func(t *testing.T) {
			cfg := deceptionConfig(t, up.URL, mode)
			if mode == config.ModeEnforce {
				cfg.Allowlist.CIDRs = []string{"203.0.113.0/24"}
			}
			srv, _ := startServer(t, cfg)
			base := "http://" + srv.Addrs()[0].String()
			store := srv.Deception().DecisionStore()
			addManual(t, store, "203.0.113.71", "block", true)
			if code, _ := getAs(t, base, "/", "203.0.113.71", nil); code != http.StatusForbidden {
				t.Fatalf("enforce_in_shadow block alone: %d", code)
			}
			now := time.Now()
			if _, err := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeCIDR, Value: "203.0.113.0/24", Action: "block",
				Origin: decision.OriginManual, CreatedAt: now, ExpiresAt: now.Add(4 * time.Hour)}); err != nil {
				t.Fatal(err)
			}
			if code, _ := getAs(t, base, "/", "203.0.113.71", nil); code != http.StatusForbidden {
				t.Fatalf("after also blocking the /24, the client gets %d", code)
			}
		})
	}
}

// Turning deception off releases decoy decisions. They must not go on
// hiding weaker decisions that still apply.
func TestDisabledDeceptionDoesNotHideOtherDecisions(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.Enabled = false
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	now := time.Now()
	add := func(origin, action string) {
		t.Helper()
		if _, err := srv.Deception().DecisionStore().Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.80",
			Action: action, Origin: origin, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	add(decision.OriginDecoy, "block")
	if code, _ := getAs(t, base, "/", "203.0.113.80", nil); code != http.StatusOK {
		t.Fatalf("decoy decision enforced with deception off: %d", code)
	}
	add(decision.OriginScenario, "challenge")
	if code, _ := getAs(t, base, "/", "203.0.113.80", nil); code != http.StatusForbidden {
		t.Fatalf("challenge hidden behind a released decoy decision: %d", code)
	}
	// Nor may they take in a later detection that asks for the same action.
	ip := "203.0.113.81"
	for _, origin := range []string{decision.OriginDecoy, decision.OriginScenario} {
		if _, err := srv.Deception().DecisionStore().Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: ip,
			Action: "block", Origin: origin, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ := getAs(t, base, "/", ip, nil); code != http.StatusForbidden {
		t.Fatalf("scenario block merged into a released decoy block: %d", code)
	}
}
