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
