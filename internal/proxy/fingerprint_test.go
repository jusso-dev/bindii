package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// These tests are about whom a decision is for that was made for what a
// fingerprint did. Scores are off, since those fade within a minute.

const python = "python-httpx/0.27.0"

func fingerprintVisitors(t *testing.T, change func(*config.Config)) *visitors {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = io.WriteString(w, "home")
		case "/api/search":
			w.WriteHeader(http.StatusBadRequest)
		case "/login":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)
	cfg := scoringConfig(t, up.URL, config.ModeEnforce)
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	cfg.Scoring.Enabled = false
	if change != nil {
		change(&cfg)
	}
	srv, _ := startServer(t, cfg)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	t.Cleanup(c.CloseIdleConnections)
	return &visitors{t: t, srv: srv, c: c}
}

// visit has the visitors get the home page.
func (v *visitors) visit(n int, userAgent string) {
	v.t.Helper()
	for i := range n {
		if b, err := v.get(fmt.Sprintf("198.51.%d.7", i), userAgent, "/", 5*time.Second); err != nil || b != "home" {
			v.t.Fatalf("visitor %d gets %.60q, %v", i, b, err)
		}
	}
}

// probe sends n requests that are refused.
func (v *visitors) probe(ip, userAgent string, n int) {
	for i := range n {
		_, _ = v.send(ip, userAgent, http.MethodPost, "/api/search", fmt.Sprintf(`{"q":"%s' OR %c"}`, strings.Fields("a union null admin sleep")[i%5], 'a'+i), 200*time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // decisions are made in the background
}

func (v *visitors) served(ip, userAgent string) bool {
	b, err := v.get(ip, userAgent, "/", 400*time.Millisecond)
	return err == nil && b == "home"
}

// An office has one address and many browsers.
func TestColleaguesBehindTheAddressOfAnAttacker(t *testing.T) {
	v := fingerprintVisitors(t, nil)
	v.probe("203.0.113.50", python, 20)
	if v.served("203.0.113.50", python) {
		t.Error("the script is served")
	}
	if !v.served("203.0.113.50", firefox) {
		t.Error("a colleague with another browser is held")
	}
}

// Visitors who have the browser of an attacker may have something refused
// once too, a mistyped password or a dead link.
func TestSmallMistakesDuringAnAttack(t *testing.T) {
	guess := func(v *visitors, ip, words string) {
		for _, w := range strings.Fields(words) {
			_, _ = v.send(ip, firefox, http.MethodPost, "/login", fmt.Sprintf(`{"user":"admin","password":%q}`, w), 200*time.Millisecond)
		}
	}
	t.Run("password", func(t *testing.T) {
		t.Parallel()
		v := fingerprintVisitors(t, nil)
		v.visit(6, firefox)
		guess(v, "203.0.113.9", "password letmein qwerty dragon monkey")
		guess(v, "198.51.3.7", "rainy-tuesday-garden")
		guess(v, "203.0.113.9", "sunshine princess football shadow master welcome batman trustno iloveyou")
		time.Sleep(300 * time.Millisecond)
		if v.served("203.0.113.9", firefox) {
			t.Error("whoever guesses passwords is served")
		}
		v.visit(6, firefox)
	})
	t.Run("icon", func(t *testing.T) {
		t.Parallel()
		v := fingerprintVisitors(t, nil)
		for i := range 20 {
			for _, p := range []string{"/", "/apple-touch-icon.png", "/favicon.ico"} {
				_, _ = v.get(fmt.Sprintf("198.51.%d.7", i), iPhone, p, 5*time.Second)
			}
		}
		for i, w := range strings.Fields("admin backup old test dev staging debug console swagger openapi users orders uploads private settings internal export import reports logs metrics status billing invoices") {
			_, _ = v.get(fmt.Sprintf("203.0.%d.9", i%8), iPhone, "/"+w, 200*time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		v.visit(20, iPhone)
	})
}

// Whoever wants every address with a fingerprint held can say so.
func TestOverrideHoldsEveryAddress(t *testing.T) {
	v := fingerprintVisitors(t, func(c *config.Config) {
		c.Scenarios.Overrides = map[string]config.ScenarioOverride{"bindii/agentic-probe-mutate-retry": {Decision: &config.ScenarioDecision{Others: "tarpit"}}}
	})
	v.visit(3, python)
	v.probe("203.0.113.9", python, 20)
	if v.served("203.0.114.9", python) {
		t.Error("another address with the fingerprint is served")
	}
}

// An IPv6 host has a /64, and is the same client at its next address.
func TestNextAddressOfTheSameHost(t *testing.T) {
	v := fingerprintVisitors(t, nil)
	v.visit(3, firefox)
	_, _ = v.get("2001:470:7:7::1", firefox, "/.env", 200*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	for ip, want := range map[string]bool{"2001:470:7:7::1": false, "2001:470:7:7::2": false, "2001:470:7:8::1": true} {
		if got := v.served(ip, firefox); got != want {
			t.Errorf("%s: served %t, want %t", ip, got, want)
		}
	}
}

// Requests are in the canary by their fingerprint, unless configured
// otherwise, and so are decisions about it at an address.
func TestCanaryDecisionsFollowTheRequests(t *testing.T) {
	for _, by := range []string{"correlation", "ip"} {
		v := fingerprintVisitors(t, func(c *config.Config) {
			c.Mode, c.Rollout.CanaryPercent, c.Rollout.CanaryKey = config.ModeCanary, 20, by
		})
		now, in := time.Now(), 0
		for i := range 400 {
			key, ip := fmt.Sprintf("%016x", i+1), netip.MustParseAddr(fmt.Sprintf("203.0.%d.%d", i/200, i%200+1))
			bucket := scoring.Key{Kind: scoring.KeyCorrelation, Val: key}
			if by == "ip" {
				bucket = scoring.Key{Kind: scoring.KeyIP, Val: ip.String()}
			}
			canary := !v.srv.gate.ShadowForKey(bucket, now)
			v.srv.Deception().Matched(scenario.Match{Scenario: "t/x", Key: scoring.Key{Kind: scoring.KeyCorrelation, Val: key},
				Action: "tarpit", Others: "none", From: []netip.Addr{ip}, Took: []netip.Addr{ip}, Duration: time.Hour, Time: now})
			d, ok := v.srv.Deception().Decisions().Lookup(identity.Client{IP: ip, CorrelationKey: key}, "", now, decision.Skip{})
			if !ok || d.Action != ActionTarpit || d.Shadow == canary {
				t.Fatalf("canary by %s: client %d in it: %t, decision %+v", by, i, canary, d)
			}
			if canary {
				in++
			}
		}
		if in < 40 || in > 130 {
			t.Errorf("canary by %s: %d of 400 clients in it", by, in)
		}
	}
}

// The inspect view shows a decision for a client under its address and under
// its fingerprint.
func TestClientDecisionIsShown(t *testing.T) {
	v := fingerprintVisitors(t, nil)
	v.srv.Deception().Decisions().Put(DecisionRecord{Key: scoring.Key{Kind: scoring.KeyCorrelation, Val: "0123456789abcdef"},
		Address: netip.MustParseAddr("203.0.113.77"), Action: ActionTarpit, Reason: "test", Origin: "scenario", Expires: time.Now().Add(time.Hour)})
	b := NewAdminBackend(v.srv, "")
	for _, key := range []string{"203.0.113.77", "0123456789abcdef"} {
		in, err := b.Inspect(key)
		if err != nil || len(in.Decisions) != 1 || in.Decisions[0].Value != "203.0.113.77|0123456789abcdef" {
			t.Errorf("%s: %+v, %v", key, in.Decisions, err)
		}
	}
	if in, _ := b.Inspect("203.0.113.78"); len(in.Decisions) != 0 {
		t.Errorf("another address: %+v", in.Decisions)
	}
}
