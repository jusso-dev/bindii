package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/rollout"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func TestObservabilityEndToEnd(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer up.Close()
	var hookMu sync.Mutex
	var hooks []map[string]any
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		hookMu.Lock()
		hooks = append(hooks, m)
		hookMu.Unlock()
	}))
	defer receiver.Close()

	cfg := testDefaults()
	cfg.Upstream.URL = up.URL
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.State.DataDir = t.TempDir()
	cfg.Allowlist.VerifiedBots.Enabled = false
	cfg.Privacy.HashClientIP = true
	cfg.Observability.DecisionsLog = config.DecisionsLog{Enabled: true, Format: "ecs", File: "stderr", Buffer: 100}
	cfg.Observability.Tracing = config.Tracing{Enabled: true, Exporter: "otlp", Endpoint: "127.0.0.1:4317", Insecure: true, SampleRatio: 0}
	cfg.Observability.Alerts.Webhooks = []config.Webhook{{Name: "soc", URL: receiver.URL + "/hook", Format: "generic", MinSeverity: "medium"}}
	cfg.Observability.Alerts.Rules.CampaignDetected = config.CampaignRule{Enabled: true, Window: config.Duration(10 * time.Minute),
		MinDistinctClients: 1, MinDecisions: 1}
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	// Swap in test sinks (in-memory spans, captured log, local receiver).
	logBuf := &syncBuf{}
	exp := tracetest.NewInMemoryExporter()
	_ = srv.obs.Close(context.Background())
	obs, err := NewObservabilityService(&cfg, srv, ObservabilityOptions{Version: "test", Secret: []byte("0123456789abcdef"),
		SpanExporter: exp, WebhookClient: receiver.Client(), DecisionLogStderr: logBuf}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	srv.obs = obs
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()

	addr := srv.Addrs()[0].String()
	for _, p := range []string{"/", "/a", "/.env"} {
		resp, err := http.Get("http://" + addr + p) // #nosec G107 -- loopback test
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}
	// Metrics.
	var m bytes.Buffer
	_ = observe.Default.WritePrometheus(&m)
	// Every metric the issue lists is exposed (series that need data,
	// such as feed versions or bouncers, at least have their family).
	for _, want := range []string{`bindii_requests_total{route="*/",method="GET",status_class="2xx"}`, "bindii_request_duration_seconds_bucket",
		"bindii_inspection_duration_seconds_bucket", "bindii_inspection_budget_exceeded_total", "bindii_circuit_open 0",
		"# TYPE bindii_decisions_total counter", "bindii_active_decisions", "# TYPE bindii_score_histogram histogram",
		"bindii_scenario_matches_total", "bindii_scenario_budget_exceeded_total", `bindii_decoy_hits_total{decoy="/.env"}`,
		"bindii_tarpit_active_connections", "bindii_tarpit_seconds_total", "bindii_canary_reuse_total",
		"bindii_state_entries", "bindii_state_evictions_total", "# TYPE bindii_feed_version_info gauge",
		"# TYPE bindii_feed_updates_total counter", "bindii_rollback_active", "# TYPE bindii_bouncer_last_seen_seconds gauge",
		`bindii_build_info{version="test"`} {
		if !strings.Contains(m.String(), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	// The decoy hit created a decision inside the pipeline; it is counted.
	if !strings.Contains(m.String(), `bindii_decisions_total{action="tarpit",origin="decoy",scenario="bindii/decoy-hit"`) {
		t.Errorf("pipeline decision not counted:\n%s", grepLines(m.String(), "bindii_decisions_total"))
	}
	if strings.Contains(m.String(), "127.0.0.1") {
		t.Error("a client address appeared as a metric label")
	}
	// Decision log: the decoy hit, in ECS, with a hashed client address.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logBuf.String(), `"event"`) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	line := logBuf.String()
	if !strings.Contains(line, `"bindii/decoy-hit"`) || !strings.Contains(line, `"address":"iph_`) || strings.Contains(line, "127.0.0.1") {
		t.Fatalf("decision log: %s", line)
	}
	// Decisions from the store are counted and logged.
	now := time.Now()
	_, _ = srv.decep.DecisionStore().Add(context.Background(), decision.Decision{Scope: decision.ScopeClient, Value: "203.0.113.88|0123456789abcdef", Action: "tarpit",
		Origin: decision.OriginScenario, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	for !strings.Contains(logBuf.String(), `|0123456789abcdef"`) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := logBuf.String(); strings.Contains(got, "203.0.113.88") || !strings.Contains(got, `|0123456789abcdef"`) {
		t.Errorf("a decision for a client is not logged with its address hashed: %s", got)
	}
	_, _ = srv.decep.DecisionStore().Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.9", Action: "block",
		Origin: decision.OriginManual, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	for !strings.Contains(logBuf.String(), `"dataset":"bindii.decision"`) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(logBuf.String(), `"dataset":"bindii.decision"`) {
		t.Fatal("decision record missing")
	}
	// Campaign alert to the webhook: an agentic-scenario decision (from any
	// source) counts; the decoy hit above does not.
	srv.scen.emit(scenario.Match{Scenario: "bindii/agentic-probe-mutate-retry", Key: scoring.Key{Kind: scoring.KeyIP, Val: "198.51.100.7"},
		Action: "tarpit", Duration: time.Hour, Time: now, ClientIP: "198.51.100.7", Labels: map[string]string{"category": "agentic-attack"}})
	obs.camp.Flush()
	obs.EvaluateRules()
	for time.Now().Before(deadline) {
		hookMu.Lock()
		n := len(hooks)
		hookMu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	hookMu.Lock()
	if len(hooks) == 0 || hooks[0]["rule"] != "campaign_detected" {
		t.Fatalf("webhook: %v", hooks)
	}
	hookMu.Unlock()
	// Traces: only the decoy request (a decision) is exported, with stage spans.
	_ = obs.tracing.Provider.ForceFlush(context.Background())
	names := map[string]int{}
	for _, s := range exp.GetSpans() {
		names[s.Name]++
	}
	if names["bindii GET */"] != 1 || names["stage deception"] < 1 {
		t.Fatalf("spans: %v", names)
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// One agentic decision counts once, whatever made it, and clients are
// keyed consistently, so thresholds mean what they say.
func TestCampaignCountsEachDecisionOnce(t *testing.T) {
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	cfg.Observability.Alerts.Rules.CampaignDetected = config.CampaignRule{Enabled: true, Window: config.Duration(10 * time.Minute),
		MinDistinctClients: 3, MinDecisions: 3}
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.obs.Close(context.Background()) }()
	store := srv.decep.DecisionStore()
	now := time.Now()
	add := func(v, origin string) {
		_, _ = store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: v, Action: "tarpit",
			Scenario: "bindii/agentic-probe-mutate-retry", Origin: origin, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	}
	// This pipeline's match (which also creates a scenario decision): one count.
	srv.scen.emit(scenario.Match{Scenario: "bindii/agentic-probe-mutate-retry", Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.1"},
		Action: "tarpit", Duration: time.Hour, Time: now, ClientIP: "203.0.113.1", Labels: map[string]string{"category": "agentic-attack"}})
	add("203.0.113.2", decision.OriginManual) // an API client
	// A non-agentic decision and an extension of an existing one do not count.
	_, _ = store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.3", Action: "block",
		Scenario: "bindii/scanner-user-agent", Origin: decision.OriginScenario, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	add("203.0.113.2", decision.OriginManual) // an extension: not a creation
	srv.obs.camp.Flush()
	if c := srv.obs.camp.Evaluate(); c.Firing {
		t.Fatalf("two agentic decisions fired a 3-client campaign: %+v", c)
	}
	add("203.0.113.4", decision.OriginFeed)
	srv.obs.camp.Flush()
	c := srv.obs.camp.Evaluate()
	if !c.Firing || !strings.Contains(c.Summary, "3 clients") || !strings.Contains(c.Summary, " 3 times") {
		t.Fatalf("campaign: %+v", c)
	}
}

// Log-only agentic scenario matches (no decision) still count towards a
// campaign and reach the SIEM log, with the client's fingerprint.
func TestLogOnlyAgenticMatches(t *testing.T) {
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	cfg.Observability.DecisionsLog = config.DecisionsLog{Enabled: true, Format: "json", File: "stderr", Buffer: 100}
	cfg.Observability.Alerts.Rules.CampaignDetected = config.CampaignRule{Enabled: true, Window: config.Duration(10 * time.Minute),
		MinDistinctClients: 2, MinDecisions: 2}
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.obs.Close(context.Background())
	buf := &syncBuf{}
	obs, err := NewObservabilityService(&cfg, srv, ObservabilityOptions{Version: "t", DecisionLogStderr: buf}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = obs.Close(context.Background()) }()
	for _, ip := range []string{"203.0.113.21", "203.0.113.22"} {
		srv.scen.emit(scenario.Match{Scenario: "bindii/agentic-machine-cadence", Key: scoring.Key{Kind: scoring.KeyIP, Val: ip},
			Action: "log", Time: time.Now(), ClientIP: ip, ASN: 64500, JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", Path: "/api/{id}",
			Labels: map[string]string{"category": "agentic-attack"}})
	}
	obs.camp.Flush()
	c := obs.camp.Evaluate()
	if !c.Firing {
		t.Fatalf("log-only agentic matches did not count: %+v", c)
	}
	var n observe.Notification
	c.Fill(&n)
	if len(n.TopJA4s) != 1 || len(n.TopASNs) != 1 {
		t.Fatalf("fingerprints missing from the summary: %+v", n)
	}
	deadline := time.Now().Add(3 * time.Second)
	for strings.Count(buf.String(), "scenario_match") < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if strings.Count(buf.String(), `"outcome":"scenario_match"`) != 2 || !strings.Contains(buf.String(), `"path":"/api/{id}"`) {
		t.Fatalf("log-only matches not logged: %s", buf.String())
	}
}

// Observability must not take over the scenario update callback the
// rollback breaker relies on; a feed scenario match that becomes a feed
// decision counts once.
func TestObservabilityKeepsBreakerHookAndCountsFeedMatchesOnce(t *testing.T) {
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	cfg.Observability.Alerts.Rules.CampaignDetected = config.CampaignRule{Enabled: true, Window: config.Duration(10 * time.Minute),
		MinDistinctClients: 1, MinDecisions: 2}
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.obs.Close(context.Background()) }()
	srv.scen.mu.RLock()
	cb := srv.scen.onUpdate
	srv.scen.mu.RUnlock()
	if cb == nil {
		t.Fatal("scenario update callback cleared")
	}
	// A feed-origin agentic match: the match sink and the decision both
	// see it, but it counts once.
	srv.scen.emit(scenario.Match{Scenario: "bindii/agentic-probe-mutate-retry", Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.31"},
		Action: "tarpit", Duration: time.Hour, Time: time.Now(), Origin: "feed", ClientIP: "203.0.113.31", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
		Labels: map[string]string{"category": "agentic-attack"}})
	srv.obs.camp.Flush()
	if c := srv.obs.camp.Evaluate(); c.Firing {
		t.Fatalf("one feed match counted twice: %+v", c)
	}
	srv.scen.emit(scenario.Match{Scenario: "bindii/agentic-probe-mutate-retry", Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.32"},
		Action: "tarpit", Duration: time.Hour, Time: time.Now(), ClientIP: "203.0.113.32", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
		Labels: map[string]string{"category": "agentic-attack"}})
	srv.obs.camp.Flush()
	c := srv.obs.camp.Evaluate()
	if !c.Firing {
		t.Fatalf("two matches did not fire: %+v", c)
	}
	var n observe.Notification
	c.Fill(&n)
	if len(n.TopJA4s) != 1 {
		t.Fatalf("fingerprint not handed to the decision: %+v", n)
	}
}

// Disabling a rule resolves its firing alert; a breaker trip between
// evaluations still alerts.
func TestRuleDisableResolvesAndBreakerTripAlerts(t *testing.T) {
	var mu sync.Mutex
	var sent []observe.Notification
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.obs.Close(context.Background()) }()
	o := srv.obs
	o.alerts = observe.NewAlertManager(func(n observe.Notification) { mu.Lock(); sent = append(sent, n); mu.Unlock() }, time.Hour, nil, nil)
	srv.engine.breaker.trips.Add(1) // opened and closed again before the tick
	o.EvaluateRules()
	o.EvaluateRules() // no new trip: resolves
	mu.Lock()
	if len(sent) != 2 || sent[0].Rule != "circuit_breaker_open" || sent[0].Status != "firing" || sent[1].Status != "resolved" {
		t.Fatalf("breaker trip: %+v", sent)
	}
	sent = nil
	mu.Unlock()
	srv.engine.breaker.trips.Add(1)
	o.EvaluateRules()
	off := cfg
	off.Observability.Alerts.Rules.CircuitBreakerOpen = false
	o.Reload(&off)
	o.EvaluateRules()
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 2 || sent[1].Status != "resolved" {
		t.Fatalf("disabled rule not resolved: %+v", sent)
	}
}

// The alert is for bouncers that are gone, not for those that could not reach
// Bindii while it was down itself, or that say something less often than the
// alert would like.
func TestMissingBouncerAlert(t *testing.T) {
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.obs.Close(context.Background()) }()
	if up := time.Since(srv.obs.started); up > time.Minute {
		t.Errorf("started %s ago", up)
	}
	if _, err := srv.keys.Add(t.Context(), "fw", decision.PermRead); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		seen, up, limit time.Duration
		want            bool
	}{
		"gone":                                   {6 * time.Minute, time.Hour, 5 * time.Minute, true},
		"in contact":                             {time.Minute, time.Hour, 5 * time.Minute, false},
		"Bindii has just started again":          {time.Hour, 15 * time.Second, 5 * time.Minute, false},
		"gone since before Bindii started again": {time.Hour, 6 * time.Minute, 5 * time.Minute, true},
		"between two signs of life":              {80 * time.Second, time.Hour, 30 * time.Second, false},
		"gone, with a short limit":               {2 * time.Minute, time.Hour, 30 * time.Second, true},
	} {
		if _, err := srv.db.SQL().Exec(`UPDATE bouncers SET last_seen = ?`, time.Now().Add(-c.seen).UnixNano()); err != nil {
			t.Fatal(err)
		}
		var sent []observe.Notification
		o := srv.obs
		o.alerts = observe.NewAlertManager(func(n observe.Notification) { sent = append(sent, n) }, time.Hour, nil, nil)
		o.started = time.Now().Add(-c.up)
		rules := *o.rules.Load()
		rules.BouncerMissingFor = config.Duration(c.limit)
		o.rules.Store(&rules)
		o.EvaluateRules()
		if got := len(sent) == 1 && sent[0].Rule == "bouncer_missing"; got != c.want || len(sent) > 1 {
			t.Errorf("%s: alert %v, want %v (%+v)", name, got, c.want, sent)
		}
	}
}

// Whoever is woken by an alert has to be able to trust it. With fail_mode:
// closed nothing passes while inspection is suspended, and the alert said the
// opposite.
func TestAlertsSayWhatHappens(t *testing.T) {
	var sent []observe.Notification
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.obs.Close(context.Background()) }()
	o := srv.obs
	o.alerts = observe.NewAlertManager(func(n observe.Notification) { sent = append(sent, n) }, time.Hour, nil, nil)
	last := func() string {
		if len(sent) == 0 {
			return "nothing sent"
		}
		n := sent[len(sent)-1]
		return n.Severity + " " + n.Status + ": " + n.Summary
	}
	for _, c := range []struct {
		closed bool
		want   string
	}{{false, "high firing: Inspection failed too often and is suspended for a while. Until then requests pass without it"},
		{true, "critical firing: Inspection failed too often and is suspended for a while. Until then Bindii refuses all requests (inspection.fail_mode: closed)"}} {
		s := srv.engine.Settings()
		s.FailClosed = c.closed
		srv.engine.Apply(s)
		srv.engine.breaker.trips.Add(1)
		if o.EvaluateRules(); last() != c.want {
			t.Errorf("fail closed %t: %q", c.closed, last())
		}
		o.EvaluateRules() // resolved
	}

	srv.gate.Breaker.Restore(rollout.State{Tripped: true, TrippedAt: time.Now(), Reason: "12.4% of requests would be stopped"})
	for how, tell := range map[string]func(){
		"at once": func() {
			o.onAlert(observe.Alert{Name: "rollback_tripped", Fields: map[string]any{}, Message: rollbackMessage("12.4% of requests would be stopped")})
		},
		"when the rules are asked": o.EvaluateRules,
	} {
		o.alerts = observe.NewAlertManager(func(n observe.Notification) { sent = append(sent, n) }, time.Hour, nil, nil)
		if tell(); last() != "critical firing: Bindii stopped enforcing: 12.4% of requests would be stopped. To enforce again: bindii rollout resume" {
			t.Errorf("rollback, %s: %q", how, last())
		}
	}
	srv.gate.Breaker.Restore(rollout.State{})
	o.onAlert(observe.Alert{Name: "rollback_resumed", Message: "Enforcement resumed (operator)"})
	if last() != "critical resolved: Enforcement resumed (operator)" {
		t.Errorf("resumed: %q", last())
	}
}

// Repeat triggers by the same client count: a client looping through an
// enforcing agentic scenario adds to the campaign each time, while the
// decision it creates is not counted again.
func TestRepeatAgenticMatchesCount(t *testing.T) {
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	cfg.Observability.Alerts.Rules.CampaignDetected = config.CampaignRule{Enabled: true, Window: config.Duration(10 * time.Minute),
		MinDistinctClients: 1, MinDecisions: 3}
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.obs.Close(context.Background()) }()
	m := scenario.Match{Scenario: "bindii/agentic-probe-mutate-retry", Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.41"},
		Action: "tarpit", Duration: time.Hour, ClientIP: "203.0.113.41", Labels: map[string]string{"category": "agentic-attack"}}
	for i := 0; i < 2; i++ {
		m.Time = time.Now()
		srv.scen.emit(m) // first creates a decision, second extends it
	}
	srv.obs.camp.Flush()
	if c := srv.obs.camp.Evaluate(); c.Firing {
		t.Fatalf("two matches counted three times: %+v", c)
	}
	m.Time = time.Now()
	srv.scen.emit(m)
	srv.obs.camp.Flush()
	if c := srv.obs.camp.Evaluate(); !c.Firing {
		t.Fatalf("three repeat matches did not reach min_decisions 3: %+v", c)
	}
}

// A correlation-scoped agentic scenario (one framework behind rotating
// addresses) counts each source address as a client.
func TestCampaignClientsAreAddresses(t *testing.T) {
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	cfg.Observability.Alerts.Rules.CampaignDetected = config.CampaignRule{Enabled: true, Window: config.Duration(10 * time.Minute),
		MinDistinctClients: 3, MinDecisions: 3}
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.obs.Close(context.Background()) }()
	for _, ip := range []string{"203.0.113.51", "203.0.113.52", "203.0.113.53"} {
		srv.scen.emit(scenario.Match{Scenario: "bindii/agentic-proxy-rotation", Key: scoring.Key{Kind: scoring.KeyCorrelation, Val: "ck_shared"},
			Action: "log", Time: time.Now(), ClientIP: ip, Labels: map[string]string{"category": "agentic-attack"}})
	}
	srv.obs.camp.Flush()
	if c := srv.obs.camp.Evaluate(); !c.Firing || !strings.Contains(c.Summary, "3 clients") {
		t.Fatalf("rotating addresses behind one correlation key: %+v", c)
	}
}

func TestRollbackAlertSurvivesWebhookOutage(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	var calls atomic.Int32
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 3 { // down for the first delivery (three attempts, three seconds)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		got[m["rule"].(string)+"/"+m["status"].(string)]++
		mu.Unlock()
	}))
	defer receiver.Close()
	cfg := testDefaults()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	cfg.Observability.Alerts.Webhooks = []config.Webhook{{Name: "soc", URL: receiver.URL, Format: "generic"}}
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.obs.Close(context.Background())
	var offset atomic.Int64
	obs, err := NewObservabilityService(&cfg, srv, ObservabilityOptions{WebhookClient: receiver.Client(),
		Now: func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = obs.Close(context.Background()) }()
	// Automatic rollback trips and stays tripped.
	srv.gate.Breaker.Restore(rollout.State{Tripped: true, TrippedAt: time.Now(), Reason: "spike"})
	srv.gate.onBreaker(rollout.Event{Tripped: true, Reason: "spike", Time: time.Now()})
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, failed := obs.hooks.Stats(); failed == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Two hours pass (repeat_interval is 15 minutes); the receiver is back.
	for i := 0; i < 8; i++ {
		offset.Add(int64(16 * time.Minute))
		obs.EvaluateRules()
	}
	time.Sleep(500 * time.Millisecond)
	sent, failed := obs.hooks.Stats()
	mu.Lock()
	defer mu.Unlock()
	if got["rollback_triggered/firing"] == 0 {
		t.Fatalf("rollback still active (%v) but the critical alert was never delivered: sent=%d failed=%d active=%q", srv.gate.Breaker.Tripped(), sent, failed, obs.alerts.Active())
	}
}

func TestCanaryReuseLogPathIsNormalised(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	logBuf := &syncBuf{}
	cfg.Observability.DecisionsLog = config.DecisionsLog{Enabled: true, Format: "json", File: "stderr", Buffer: 100}
	obs, err := NewObservabilityService(&cfg, srv, ObservabilityOptions{DecisionLogStderr: logBuf}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + srv.Addrs()[0].String()
	_, body := getAs(t, base, "/.env", "203.0.113.10", nil)
	canaries := srv.Deception().Svc.Canaries.Find(body)
	if len(canaries) == 0 {
		t.Fatal("setup: no canary")
	}
	_, _ = getAs(t, base, "/orders/48213377/reset/9f8e7d6c5b4a39281706f5e4d3c2b1a0", "198.51.100.30", map[string]string{"Authorization": "Bearer sk-proj-" + canaries[0]})
	_ = obs.Close(context.Background())
	for _, line := range strings.Split(logBuf.String(), "\n") {
		if strings.Contains(line, "9f8e7d6c5b4a39281706f5e4d3c2b1a0") || strings.Contains(line, "48213377") {
			t.Errorf("raw path identifiers in the decision log: %s", line)
		}
	}
	if !strings.Contains(logBuf.String(), "canary_reuse") {
		t.Fatalf("setup: no canary record: %s", logBuf.String())
	}
}
