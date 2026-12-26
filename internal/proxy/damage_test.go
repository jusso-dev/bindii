package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/feeds"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/rollout"
)

// A damaged decision database must not take the application down, unless the
// operator chose to fail closed.
func TestStartWithDamagedDecisionDatabase(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.DecisionAPI.Enabled = true
	path := filepath.Join(cfg.State.DataDir, decision.DBFile)
	damaged := bytes.Repeat([]byte("not a database. "), 512)
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}

	closed := cfg
	closed.Inspection.FailMode = config.FailClosed
	if _, err := NewServer(newTestProvider(t, closed), NewEngine(SettingsFromConfig(&closed), quietLog()), quietLog()); err == nil {
		t.Fatal("fail_mode: closed started without the decision database")
	}

	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	if code, body := getAs(t, base, "/", "203.0.113.61", nil); code != http.StatusOK || body != "real app" {
		t.Fatalf("not serving: %d %q", code, body)
	}
	addManual(t, srv.Deception().DecisionStore(), "203.0.113.60", "block", false)
	if code, _ := getAs(t, base, "/", "203.0.113.60", nil); code != http.StatusForbidden {
		t.Fatalf("a new block is not enforced: %d", code)
	}
	if h := NewAdminBackend(srv, "").Status(context.Background()).Health["decisions"]; !strings.HasPrefix(h, "degraded: ") {
		t.Fatalf("health %q", h)
	}
	rec := httptest.NewRecorder()
	observe.Default.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	if !strings.Contains(rec.Body.String(), "\nbindii_decision_database_up 0\n") {
		t.Fatal("the metrics do not show the missing database")
	}
	// Bouncers must not take this for a revoked key.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/decisions", http.NoBody)
	req.Header.Set("Authorization", "Bearer bk_some_key")
	mux := http.NewServeMux()
	srv.NewDecisionAPI().Register(mux)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("decision API answered %d: %s", rec.Code, rec.Body)
	}
	if err := srv.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, damaged) {
		t.Fatalf("the damaged file was changed (%v)", err)
	}
}

// Losing saved state must be visible in the log: a tripped rollback in it is
// forgotten.
func TestDamagedRolloutFilesAreLogged(t *testing.T) {
	cfg := testDefaults()
	for _, f := range []string{rollout.StateFile, rollout.ReportFile} {
		if err := os.WriteFile(filepath.Join(cfg.State.DataDir, f), []byte(`{"mode":`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	g, err := NewRolloutGate(&cfg, NewEngine(SettingsFromConfig(&cfg), quietLog()), GateOptions{Persist: true}, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(cfg.State.DataDir, rollout.StateFile+".damaged")); err != nil || string(b) != `{"mode":` {
		t.Errorf("the damaged state was not kept: %q, %v", b, err)
	}
	for _, want := range []string{rollout.StateFile, rollout.ReportFile} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("nothing logged about %s:\n%s", want, buf.String())
		}
	}
}

// Turning a feed off removes what its scenarios decided, also right after a
// start, when none of them has been loaded.
func TestDeactivateRemovesDecisionsOfEarlierRuns(t *testing.T) {
	cfg := testDefaults()
	store := decision.NewStore(decision.Options{})
	fs, err := NewFeedService(&cfg, func() *decision.Store { return store }, nil, nil, FeedOptions{}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i, src := range []string{"gone", "kept"} {
		if _, err := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113." + strconv.Itoa(i+1), Action: "block",
			Origin: decision.OriginFeed, Scenario: "their/scenario", Reason: FeedReasonPrefix + src, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	fs.Deactivate("gone")
	left, _ := store.Snapshot(decision.Filter{IncludeShadow: true})
	if len(left) != 1 || left[0].Reason != FeedReasonPrefix+"kept" {
		t.Fatalf("left: %+v", left)
	}
}

// A feed whose state is repaired while a new version is staged must get the
// version that was enforcing back too, not only the staged one.
func TestRepairedStateRestoresTheLiveVersion(t *testing.T) {
	f, store := feedService(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	in, root := t.TempDir(), t.TempDir()
	src := feeds.Source{Name: "intel", Path: in, Trusted: []feeds.PublicKey{{ID: feeds.KeyID(pub), Key: pub}},
		Subscribe: map[feeds.IndicatorKind]bool{feeds.KindIPv4: true}}
	publish := func(v string) {
		t.Helper()
		m := &feeds.Manifest{Feed: "intel", Version: v, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(24 * time.Hour)}
		files := map[string][]byte{"indicators/ipv4.txt": []byte("203.0.113.7\n")}
		raw, err := feeds.Build(m, files, func(m *feeds.Manifest) error { return feeds.Sign(m, priv) })
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_ = feeds.Pack(&buf, raw, files)
		if err := os.WriteFile(filepath.Join(in, v+".bundle.tar.zst"), buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := f.Updater.Update(context.Background(), "intel", false); err != nil {
			t.Fatal(err)
		}
	}
	blocked := func() bool {
		d, ok := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.7")}, "")
		return ok && !d.Shadow
	}
	s := feeds.Settings{Limits: feeds.DefaultLimits(), StagingPeriod: time.Hour}
	f.Updater = feeds.NewUpdater(root, s, []feeds.Source{src}, f, nil)
	publish("1.0.0") // enforcing
	s.Staged = true
	f.Updater.Apply(s, []feeds.Source{src})
	publish("1.0.1") // staged beside it
	if !blocked() {
		t.Fatal("the test itself: the live version does not enforce")
	}

	path := filepath.Join(root, "intel", "state.json")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, good[:len(good)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	// A new process, with the decisions the database kept.
	cfg := testDefaults()
	f2, err := NewFeedService(&cfg, func() *decision.Store { return store }, nil, nil, FeedOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f2.Updater = feeds.NewUpdater(root, s, []feeds.Source{src}, f2, nil)
	f2.Updater.Restore()
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		f2.Updater.Tick()
	}
	if st, err := f2.Updater.Store().LoadState("intel"); err != nil || st.Phase != feeds.PhaseStaged || len(st.Previous) != 1 {
		t.Fatalf("the test itself: %+v %v", st, err)
	}
	if !blocked() {
		t.Error("the state is repaired, but the live version 1.0.0 enforces nothing while 1.0.1 is staged")
	}
}

// A full disk is an alert as long as it lasts.
func TestDecisionsThatAreNotSavedAlert(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	srv, _ := startServer(t, deceptionConfig(t, up.URL, config.ModeEnforce))
	firing := func() bool {
		srv.obs.EvaluateRules()
		return slices.ContainsFunc(srv.obs.alerts.Active(), func(s string) bool { return strings.Contains(s, "decision_database_unavailable") })
	}
	health := func() string { return NewAdminBackend(srv, "").Status(t.Context()).Health["decisions"] }
	if firing() || health() != "ok" {
		t.Fatalf("from the start: %s", health())
	}
	if _, err := srv.db.SQL().ExecContext(t.Context(), "PRAGMA query_only = ON"); err != nil {
		t.Fatal(err)
	}
	addManual(t, srv.Deception().DecisionStore(), "203.0.113.60", "block", false)
	waitFor(t, func() bool { return strings.Contains(health(), "not being saved") })
	if !firing() {
		t.Error("no alert")
	}
	if _, err := srv.db.SQL().ExecContext(t.Context(), "PRAGMA query_only = OFF"); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(15 * time.Second); firing() && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
	}
	if firing() || health() != "ok" {
		t.Errorf("the alert stays: %s", health())
	}
}
