package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

func holdAt(v *visitors, ip string) {
	v.srv.Deception().Decisions().Put(DecisionRecord{Key: scoring.Key{Kind: scoring.KeyCorrelation, Val: "0123456789abcdef"},
		Address: netip.MustParseAddr(ip), Action: ActionTarpit, Reason: "test", Origin: decision.OriginScenario, Expires: time.Now().Add(time.Hour)})
}

// source.ip in ECS has to be an address: Elasticsearch refuses a document with
// a network there, and with it the record of the decision.
func TestSourceIPOfAClientDecision(t *testing.T) {
	file := filepath.Join(t.TempDir(), "decisions.log")
	v := fingerprintVisitors(t, func(c *config.Config) {
		c.Observability.DecisionsLog = config.DecisionsLog{Enabled: true, Format: "ecs", File: file, Buffer: 100}
	})
	want := map[string]string{"203.0.113.77": "203.0.113.77|", "": "2001:470:7:7::/64|"}
	holdAt(v, "203.0.113.77")
	holdAt(v, "2001:470:7:7::1")
	var lines []string
	waitFor(t, func() bool {
		b, _ := os.ReadFile(file)
		lines = strings.Split(strings.TrimSpace(string(b)), "\n")
		return len(lines) >= 2
	})
	for _, l := range lines {
		var doc struct {
			Source struct{ IP string }
		}
		if err := json.Unmarshal([]byte(l), &doc); err != nil {
			t.Fatal(err)
		}
		if value, ok := want[doc.Source.IP]; !ok || !strings.Contains(l, value) {
			t.Errorf("source.ip %q in %s", doc.Source.IP, l)
		}
		delete(want, doc.Source.IP)
	}
}

// Bouncers get no decision on a client that is allowlisted.
func TestAllowlistedClientsAreExempt(t *testing.T) {
	v := fingerprintVisitors(t, func(c *config.Config) {
		c.Allowlist.CIDRs = []string{"203.0.113.0/24", "2001:470:7::/48", "2001:470:9:9::1/128"}
	})
	for ip, exempt := range map[string]bool{"203.0.113.77": true, "198.51.100.7": false, "2001:470:7:7::1": true, "2001:470:8:8::1": false,
		"2001:470:9:9::1": false} { // the rest of that /64 is not allowlisted
		holdAt(v, ip)
		found := false
		ds, _ := v.srv.Deception().DecisionStore().List(t.Context(), decision.Filter{})
		for _, d := range ds {
			found = found || strings.HasPrefix(d.Value, strings.TrimSuffix(ip, "1"))
		}
		if found == exempt {
			t.Errorf("%s: a bouncer is told: %t", ip, found)
		}
	}
}

// A monitor that is known by its User-Agent comes from another address of its
// /64 next time, and a bouncer does not see User-Agents. What Bindii decides
// about that /64 by itself does not reach bouncers, then. What an operator does,
// does, but for the addresses that are known.
func TestAllowlistedHostIsExemptWithAllAddresses(t *testing.T) {
	v := fingerprintVisitors(t, func(c *config.Config) {
		c.Allowlist.UserAgents = []config.UAAllow{{Match: "Monitor/1", CIDRs: []string{"2001:470:1::/48"}}}
	})
	store := v.srv.Deception().DecisionStore()
	for i, c := range []struct {
		value, origin string
		monitor       bool
		exempt        bool
		except        int
	}{
		{"2001:470:1:1::/64", decision.OriginScenario, true, true, 0},
		{"2001:470:1:2::/64", decision.OriginManual, true, false, 1},
		{"2001:470:1:3::/64", decision.OriginScenario, false, false, 0},
		{"2001:470:1:4::/63", decision.OriginScenario, true, false, 1}, // more than one host
	} {
		d, err := store.Add(t.Context(), decision.Decision{Scope: decision.ScopeCIDR, Value: c.value, Action: "block", Scenario: "test/s", Origin: c.origin, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(i, err)
		}
		if c.monitor {
			_, _ = v.get(strings.Split(c.value, "/")[0]+"9", "Monitor/1", "/", 5*time.Second)
		}
		waitFor(t, func() bool { d, _ = store.Get(d.ID); return !c.monitor || d.Exempt || len(d.Except) > 0 })
		if d.Exempt != c.exempt || len(d.Except) != c.except {
			t.Errorf("%s, %s: exempt %t, except %v", c.value, c.origin, d.Exempt, d.Except)
		}
	}
}

// The page about a client shows what that one did, also if it is allowlisted by
// its User-Agent and is counted apart from its /64, which its address does not tell.
func TestInspectAnAllowlistedAddress(t *testing.T) {
	v := fingerprintVisitors(t, func(c *config.Config) {
		c.Scoring.Enabled = true
		c.Allowlist.UserAgents = []config.UAAllow{{Match: "Monitor/1", CIDRs: []string{"2001:470:1::/48"}}}
	})
	for range 12 {
		_, _ = v.get("2001:470:1:5::10", "Monitor/1", "/", 5*time.Second)
	}
	_, _ = v.get("2001:470:1:5::20", firefox, "/", 5*time.Second)
	b := NewAdminBackend(v.srv, "test")
	for ip, want := range map[string]float64{"2001:470:1:5::10": 12, "2001:470:1:5::20": 1, "2001:470:1:5::30": 1} {
		got := -1.0
		waitFor(t, func() bool {
			in, err := b.Inspect(ip)
			if err != nil {
				t.Fatal(err)
			}
			got = in.Behaviour["requests_60s"]
			return got >= want
		})
		if got != want {
			t.Errorf("%s: %v requests, want %v", ip, got, want)
		}
	}
}

// Names of one host are the same to a scenario, as they are to a route.
func TestHostOfAnEvent(t *testing.T) {
	for host, want := range map[string]string{
		"api.example.com": "api.example.com", "API.example.com.": "api.example.com", "api.example.com.:8443": "api.example.com:8443",
		"[2001:DB8::1]:80": "[2001:db8::1]:80", "[2001:db8::1]": "[2001:db8::1]", "": "",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = host
		ev := buildEvent(&RequestContext{Request: r, Annotations: map[string]any{}}, func(*RequestContext) string { return "" }, func(identity.Client) bool { return false })
		if ev.Host != want {
			t.Errorf("%q: %q, want %q", host, ev.Host, want)
		}
	}
}
