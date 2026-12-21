package cli

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/admin"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/rollout"
)

var updateGolden = flag.Bool("update", false, "update golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *updateGolden {
		_ = os.WriteFile(path, got, 0o600)
	}
	want, err := os.ReadFile(path) // #nosec G304 -- test fixture
	if err != nil {
		t.Fatalf("missing golden file (run go test -update): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s changed:\n%s\nwant:\n%s", name, got, want)
	}
}

// TestStatusGolden pins the human status output, including escaping of
// attacker-influenced values (a feed error carrying an escape sequence).
func TestStatusGolden(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	st := admin.Status{Version: "0.3.0", Uptime: "3d4h", Mode: "shadow",
		Window:    admin.WindowCounts{Requests: 1284331, WouldAction: map[string]uint64{"block": 412, "tarpit": 1205}, Enforced: map[string]uint64{}},
		Decisions: admin.DecisionCounts{Active: 87, ByOrigin: map[string]int{"manual": 2, "scenario": 51, "decoy": 20, "feed": 14}},
		Feeds: []admin.FeedStatus{{Source: "bindii-community", Version: "2026.12.21.1", Verified: true, LastCheck: now.Add(-12 * time.Minute)},
			{Source: "evil", Verified: false, LastError: "bad\x1b[2Jthing"}},
		Tarpit:   admin.TarpitStatus{Active: 3},
		Rollback: admin.RollbackStatus{Mode: "shadow"},
		Health:   map[string]string{"proxy": "ok", "feeds": "degraded: evil: bad"},
	}
	var b bytes.Buffer
	writeStatus(&b, st, now)
	golden(t, "status.golden", b.Bytes())
	if bytes.Contains(b.Bytes(), []byte("\x1b")) {
		t.Fatal("escape sequence reached the terminal")
	}
}

// TestJSONGolden pins the JSON shape of status, decisions list and
// inspect (the scripting interface).
func TestJSONGolden(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	d := decision.Decision{ID: 7, Scope: decision.ScopeIP, Value: "203.0.113.7", Action: "block", Scenario: "manual", Reason: "test",
		Origin: decision.OriginManual, CreatedAt: now, ExpiresAt: now.Add(4 * time.Hour)}
	st := admin.Status{Version: "0.3.0", StartedAt: now.Add(-time.Hour), Uptime: "1h0m", Mode: "shadow",
		Health: map[string]string{"proxy": "ok"}, Requests: 10,
		Window:    admin.WindowCounts{Since: now.Add(-24 * time.Hour), Requests: 10, WouldAction: map[string]uint64{"block": 1}, Enforced: map[string]uint64{}},
		Decisions: admin.DecisionCounts{Active: 1, ByOrigin: map[string]int{"manual": 1}, ByAction: map[string]int{"block": 1}},
		Feeds:     []admin.FeedStatus{}, Tarpit: admin.TarpitStatus{TopClients: []admin.CountedEntry{}}, Rollback: admin.RollbackStatus{Mode: "shadow"}}
	in := admin.Inspect{Key: "203.0.113.7", Kind: "ip", Decisions: []decision.Decision{d}, Effective: &d, ASN: 64500,
		Behaviour: map[string]float64{"requests_60s": 3}}
	for name, v := range map[string]any{"status.json.golden": st, "decisions.json.golden": admin.DecisionList{Decisions: []decision.Decision{d}},
		"inspect.json.golden": in} {
		var b bytes.Buffer
		if err := writeJSON(&b, v); err != nil {
			t.Fatal(err)
		}
		golden(t, name, b.Bytes())
	}
}

func TestReportEscapesTrafficValues(t *testing.T) {
	var b bytes.Buffer
	printReport(&b, rollout.Report{TopUserAgents: []rollout.Counted{{Key: "evil\tagent\x1b[2J", Count: 3}},
		TopPaths: []rollout.Counted{{Key: "/a\nfake 999", Count: 1}}})
	if bytes.ContainsAny(b.Bytes(), "\x1b") || bytes.Contains(b.Bytes(), []byte("\nfake 999")) || bytes.Contains(b.Bytes(), []byte("evil\tagent")) {
		t.Fatalf("unescaped report: %q", b.String())
	}
}
