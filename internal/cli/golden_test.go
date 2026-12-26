package cli

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

// The same cases as for the dashboard, in ui_test.go of package admin.
func TestSummary(t *testing.T) {
	now := time.Date(2026, 12, 26, 17, 0, 0, 0, time.UTC)
	type counts = map[string]uint64
	for name, c := range map[string]struct {
		st          admin.Status
		lead, below string
	}{
		"enforcing": {admin.Status{Mode: "enforce", Window: admin.WindowCounts{Requests: 1394, Enforced: counts{"tarpit": 34, "challenge": 3, "log": 9, "decoy": 2}}},
			"Enforcing: 39 of 1,394 requests stopped in the last 24 hours", "34 sent to the tarpit, 3 challenged, 2 answered by decoys"},
		"enforcing, some exempt": {admin.Status{Mode: "enforce", Window: admin.WindowCounts{Requests: 1, Enforced: counts{"block": 1}, WouldAction: counts{"block": 2}}},
			"Enforcing: 1 of 1 request stopped in the last 24 hours", "1 blocked. 2 more would have been stopped"},
		"shadow": {admin.Status{Mode: "shadow", Window: admin.WindowCounts{Requests: 12, WouldAction: counts{"tarpit": 2, "log": 5}, Enforced: counts{"block": 9, "decoy": 4}}},
			"Shadow mode: 2 of 12 requests would have been stopped in the last 24 hours", "2 sent to the tarpit. 4 answered by decoys. 9 stopped by decisions that are always enforced"},
		"canary": {admin.Status{Mode: "canary", Rollback: admin.RollbackStatus{CanaryPercent: 5}, Window: admin.WindowCounts{Requests: 12, WouldAction: counts{"tarpit": 2}}},
			"Canary with 5% of clients: 0 of 12 requests stopped in the last 24 hours", "2 would have been stopped"},
		"just started":         {admin.Status{Mode: "shadow", StartedAt: now.Add(-time.Hour)}, "Shadow mode: no requests yet", ""},
		"quiet":                {admin.Status{Mode: "enforce"}, "Enforcing: no requests in the last 24 hours", ""},
		"started an hour ago":  {admin.Status{Mode: "enforce", StartedAt: now.Add(-time.Hour), Window: admin.WindowCounts{Requests: 7}}, "Enforcing: 0 of 7 requests stopped since 16:00", ""},
		"started yesterday":    {admin.Status{Mode: "enforce", StartedAt: now.Add(-22 * time.Hour), Window: admin.WindowCounts{Requests: 7}}, "Enforcing: 0 of 7 requests stopped since 25 Dec, 19:00", ""},
		"rolled back":          {admin.Status{Mode: "enforce", Rollback: admin.RollbackStatus{ForcedShadow: true}, Window: admin.WindowCounts{Requests: 394, Enforced: counts{"block": 37}, WouldAction: counts{"block": 12}}}, "Enforcement is off", "37 of 394 requests stopped in the last 24 hours. 12 more would have been stopped"},
		"inspection suspended": {admin.Status{Mode: "enforce", Inspection: admin.InspectionBypassed, Window: admin.WindowCounts{Requests: 12, Enforced: counts{"block": 9}}}, "Requests pass without inspection", "9 of 12 requests stopped in the last 24 hours"},
		"inspection fails":     {admin.Status{Mode: "enforce", Inspection: admin.InspectionRefused}, "Bindii refuses all requests", "0 of 0 requests stopped in the last 24 hours"},
	} {
		if lead, below := summary(c.st, now); lead != c.lead || below != c.below {
			t.Errorf("%s: %q, %q", name, lead, below)
		}
	}
	got := attention(admin.Status{CanaryReuse: 2, Inspection: admin.InspectionBypassed, Rollback: admin.RollbackStatus{ForcedShadow: true, TrippedAt: now, Reason: "12.4% would be stopped"},
		Health: map[string]string{"proxy": "degraded: x", "feeds": "degraded: y", "decisions": "degraded: disk is full", "scoring": "ok"}, Feeds: []admin.FeedStatus{{Source: "a", LastError: "refused"}, {Source: "b"}}})
	if want := []string{"Bindii stopped enforcing at 2026-12-26T17:00:00Z: 12.4% would be stopped. To enforce again: bindii rollout resume",
		"Inspection failed too often and is suspended. Bindii tries it again after a while; the log has the errors", "Decisions: disk is full", "The feed a cannot be updated: refused",
		"Someone used a secret that a decoy had given away, 2 times"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// Without an answer there is nothing to say about requests and decisions.
func TestTerminalDashboardWithoutAnAnswer(t *testing.T) {
	st := &tuiState{err: "connection refused"}
	if got := renderTUI(st, 100, 30, time.Now()); got != "Cannot reach Bindii: connection refused\r\n\r\nq to quit\r\n" {
		t.Errorf("at first: %q", got)
	}
	st.status = admin.Status{Version: "1.0.0", Mode: "enforce"}
	if got := renderTUI(st, 100, 30, time.Now()); !strings.HasPrefix(got, "Cannot reach Bindii: connection refused\r\nThis is how it was:\r\n\r\nEnforcing: ") {
		t.Errorf("later: %q", got)
	}
}

func TestDecisionColumns(t *testing.T) {
	d := decision.Decision{Origin: decision.OriginManual, Scenario: "manual", Reason: "credential stuffing", Shadow: true}
	if s, n := scenarioOf(d), note(d); s != "-" || n != "credential stuffing, shadow" {
		t.Errorf("by hand: %q, %q", s, n)
	}
	d = decision.Decision{Origin: decision.OriginScenario, Scenario: "bindii/decoy-hit", Reason: "decoy"}
	if s, n := scenarioOf(d), note(d); s != "bindii/decoy-hit" || n != "-" {
		t.Errorf("by a scenario: %q, %q", s, n)
	}
	for in, want := range map[time.Duration]string{89*time.Minute + 59*time.Second: "1h30m", 6*time.Hour - time.Second: "6h", 95*time.Hour + 50*time.Minute: "95h50m", 10 * time.Minute: "10m",
		119 * time.Second: "1m59s", 41 * time.Second: "41s"} {
		if got := roughly(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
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
