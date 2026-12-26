package proxy

import (
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/collab"
	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

func testCollab(t *testing.T) *CollabService {
	t.Helper()
	cfg := config.Defaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Allowlist.CIDRs = []string{"198.51.100.0/24"}
	cfg.Allowlist.ASNs = []uint32{64999}
	_, g, _ := gateEngine(t, cfg, false)
	cfg.Collab = config.Collab{Enabled: true, ShareSignals: true, Endpoint: "https://collab.example.org/v1", MinScore: 80,
		NodeKeyFile: filepath.Join(cfg.State.DataDir, "k"), Privacy: config.Defaults().Collab.Privacy}
	cl, err := collab.NewClient(CollabOptions(&cfg, "test", nil))
	if err != nil {
		t.Fatal(err)
	}
	s := &CollabService{Client: cl, log: slog.New(slog.DiscardHandler), gate: g, asn: func(a netip.Addr) uint32 {
		if netip.MustParsePrefix("192.0.2.0/24").Contains(a) {
			return 64999 // an allowlisted network, known only from enrichment
		}
		return 64500
	}}
	s.Reload(&cfg)
	return s
}

func queued(s *CollabService) []collab.Signal { return s.Client.Preview(true).Signals }

func TestCollabReportsDecoyAndCanaryEvidence(t *testing.T) {
	s := testCollab(t)
	now := time.Now()
	keys := []scoring.Key{{Kind: scoring.KeyIP, Val: "203.0.113.7"}, {Kind: scoring.KeyCorrelation, Val: "corr"}}
	s.onHit(deception.Hit{Kind: deception.HitDecoy, Decoy: "/.env", Keys: keys, Time: now})
	s.onHit(deception.Hit{Kind: deception.HitCanaryReuse, Decoy: "/.env", Keys: keys, Time: now})
	s.onHit(deception.Hit{Kind: deception.HitTarpitAbort, Keys: keys, Time: now})
	// Allowlisted infrastructure is never reported.
	s.onHit(deception.Hit{Kind: deception.HitDecoy, Decoy: "/.env", Keys: []scoring.Key{{Kind: scoring.KeyIP, Val: "198.51.100.9"}}, Time: now})
	// So is an address in an allowlisted ASN, before any request from it.
	s.onHit(deception.Hit{Kind: deception.HitDecoy, Decoy: "/.env", Keys: []scoring.Key{{Kind: scoring.KeyIP, Val: "192.0.2.9"}}, Time: now})
	s.Matched(scenario.Match{Scenario: "bindii/x", Key: scoring.Key{Kind: scoring.KeyIP, Val: "192.0.2.10"}, Action: "block", Time: now})
	got := queued(s)
	if len(got) != 2 {
		t.Fatalf("signals: %+v", got)
	}
	for _, sg := range got {
		if sg.IP != "203.0.113.7" || sg.ASN != 64500 || (sg.Evidence != collab.EvidenceDecoyHit && sg.Evidence != collab.EvidenceCanaryReuse) {
			t.Fatalf("unexpected signal %+v", sg)
		}
	}
}

func TestCollabScoreAndScenarioThresholds(t *testing.T) {
	s := testCollab(t)
	now := time.Now()
	rc := func(ip string, score float64) *RequestContext {
		return &RequestContext{ReceivedAt: now, Client: identity.Client{IP: netip.MustParseAddr(ip), JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1"},
			Annotations: map[string]any{AnnotationScoring: scoring.Result{Score: score}}}
	}
	s.observe(rc("203.0.113.1", 50)) // below min_score
	s.observe(rc("203.0.113.2", 95))
	s.observe(rc("198.51.100.3", 99)) // allowlisted
	r := rc("203.0.113.4", 99)
	r.Rollout = OutcomeAllowlisted
	s.observe(r)
	s.Matched(scenario.Match{Scenario: "bindii/x", Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.5"}, Action: "block", Time: now})
	s.Matched(scenario.Match{Scenario: "bindii/x", Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.6"}, Action: "log", Time: now})
	s.Matched(scenario.Match{Scenario: "bindii/x@staged", Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.7"}, Action: "block", Time: now})
	s.Matched(scenario.Match{Scenario: "bindii/x", Key: scoring.Key{Kind: scoring.KeyCorrelation, Val: "c"}, Action: "block", Time: now})
	// For all addresses of one host, and for a network.
	s.Matched(scenario.Match{Scenario: "bindii/x", Key: scoring.Key{Kind: scoring.KeyPrefix, Val: "2001:470:1:2::/64"}, ClientIP: "2001:470:1:2::9", Action: "block", Time: now})
	s.Matched(scenario.Match{Scenario: "bindii/x", Key: scoring.Key{Kind: scoring.KeyPrefix, Val: "203.0.113.0/24"}, ClientIP: "203.0.113.8", Action: "block", Time: now})
	// Pages of other sites made these browsers send it.
	s.Matched(scenario.Match{Scenario: "bindii/x", Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.11"}, ClientIP: "203.0.113.11", Part: identity.Embedded, Action: "block", Time: now})
	e := rc("203.0.113.12", 99)
	e.Client.Embedded = true
	s.observe(e)
	s.onHit(deception.Hit{Kind: deception.HitDecoy, Decoy: "/.env", Keys: ClientKeys(identity.Client{IP: netip.MustParseAddr("203.0.113.13"), CorrelationKey: "c", Embedded: true}, ""), Time: now})
	got := map[string]collab.Evidence{}
	for _, sg := range queued(s) {
		got[sg.IP] = sg.Evidence
	}
	want := map[string]collab.Evidence{"203.0.113.2": collab.EvidenceScoreThreshold, "203.0.113.5": collab.EvidenceScenarioMatch, "2001:470:1:2::9": collab.EvidenceScenarioMatch}
	if !maps.Equal(got, want) {
		t.Fatalf("signals %v, want %v", got, want)
	}
	// min_score is hot-reloadable.
	c := config.Defaults()
	c.Collab.Enabled, c.Collab.ShareSignals, c.Collab.MinScore = true, true, 40
	s.Reload(&c)
	s.observe(rc("203.0.113.1", 50))
	if len(queued(s)) != 4 {
		t.Fatal("min_score reload not applied")
	}
}

// Whoever switches sharing off expects that nothing is shared any longer, not
// that it is after the next restart.
func TestCollabSwitchedOffByReload(t *testing.T) {
	for _, off := range []func(*config.Config){func(c *config.Config) { c.Collab.Enabled = false }, func(c *config.Config) { c.Collab.ShareSignals = false }} {
		s := testCollab(t)
		hit := func(ip string) {
			s.onHit(deception.Hit{Kind: deception.HitDecoy, Decoy: "/.env", Keys: []scoring.Key{{Kind: scoring.KeyIP, Val: ip}}, Time: time.Now()})
		}
		hit("203.0.113.7")
		cfg := config.Defaults()
		cfg.Collab.Enabled, cfg.Collab.ShareSignals = true, true
		off(&cfg)
		s.Reload(&cfg)
		hit("203.0.113.8")
		if got := queued(s); len(got) != 1 || s.Client.Status().Sharing {
			t.Errorf("after switching off: %d signals, sharing %t", len(got), s.Client.Status().Sharing)
		}
		if err := s.Client.Flush(t.Context(), true); err != nil {
			t.Errorf("something is sent: %v", err) // there is no such service
		}
		cfg.Collab.Enabled, cfg.Collab.ShareSignals = true, true
		s.Reload(&cfg)
		hit("203.0.113.9")
		if got := queued(s); len(got) != 2 {
			t.Errorf("after switching on again: %d signals", len(got))
		}
	}
}

func TestCollabDisabledByDefault(t *testing.T) {
	c := config.Defaults()
	if c.Collab.Enabled {
		t.Fatal("collaboration must be opt-in")
	}
	s, err := NewCollabService(&c, nil, nil, nil, nil, nil, "", nil)
	if s != nil || err != nil {
		t.Fatal("service created without opt-in")
	}
	if feedsActive(&c) {
		t.Fatal("community feed active by default")
	}
	if c.Collab.CommunityFeed.Action == "block" {
		t.Fatal("community decisions must default to a non-blocking action")
	}
	var nilSvc *CollabService
	nilSvc.Start()
	nilSvc.Reload(&c)
}

// Shared paths are redacted as the client sent them. Once decoded, nothing
// shows which segments carried encoded data, or that one was two; and what
// the format does not allow would drop the whole signal.
func TestCollabRedactsEncodedPathSegments(t *testing.T) {
	for target, want := range map[string]string{
		"/patients/O%27Brien":            "/patients/{x}",
		"/share/alice%2Fsalary-2026.xls": "/share/{x}",
		"/lookup/%28555%29555-0100":      "/lookup/{x}",
		"/item/1%20OR%201":               "/item/{x}",
		"/caf%C3%A9/menu":                "/{x}/menu",
		"/users/me;ssn=078-05-1120/pay":  "/users/{x}/pay",
		"/users/alice@example.com":       "/users/{x}",
		"/orders/1234/items":             "/orders/{int}/items",
	} {
		s := testCollab(t)
		s.observe(&RequestContext{ReceivedAt: time.Now(), Request: httptest.NewRequest(http.MethodGet, target, nil),
			Client:      identity.Client{IP: netip.MustParseAddr("203.0.113.2")},
			Annotations: map[string]any{AnnotationScoring: scoring.Result{Score: 95}}})
		b := s.Client.Preview(true)
		if len(b.Signals) != 1 {
			t.Errorf("%s: %d signals queued, want 1", target, len(b.Signals))
		} else if got := b.Signals[0].Path; got != want {
			t.Errorf("%s is shared as %q, want %q", target, got, want)
		}
	}
}
