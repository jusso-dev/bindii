package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/scenario"
)

// When requests come faster than they are looked at, some are not looked at. The
// operator has to see that, or a flood would hide an attack unnoticed.
func TestDroppedEventsAreShown(t *testing.T) {
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	cfg.Upstream.URL = "http://127.0.0.1:1"
	cfg.Scenarios.QueueSize = 64
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.obs.Close(t.Context()) }()
	health := func() string { return NewAdminBackend(srv, "").Status(t.Context()).Health["scenarios"] }
	if got := health(); got != "ok" {
		t.Fatalf("before: %s", got)
	}
	if err := srv.scen.Close(t.Context()); err != nil { // nobody takes events from the queue
		t.Fatal(err)
	}
	for range 64 + 3 {
		srv.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	}
	if got := health(); !strings.HasPrefix(got, "degraded: 3 requests") {
		t.Errorf("status: %q, want the 3 requests that nobody looked at", got)
	}
	srv.scen.mu.Lock()
	srv.scen.report.Errors = scenario.Errors{{File: "broken.yaml", Msg: "a broken file"}}
	srv.scen.mu.Unlock()
	if got := health(); !strings.Contains(got, "a broken file; 3 requests") {
		t.Errorf("status with a broken file: %q, want both", got)
	}
	srv.scen.mu.Lock()
	srv.scen.report.Errors = nil
	srv.scen.mu.Unlock()
	srv.scen.lastDrop.Store(time.Now().Add(-recentDrop).UnixNano())
	if got := health(); got != "ok" {
		t.Errorf("status later: %q", got)
	}
	var b strings.Builder
	if err := observe.Default.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`bindii_events_dropped_total{engine="scenario"} 3`, `bindii_events_dropped_total{engine="scoring"} 0`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %s in the metrics:\n%s", want, grepLines(b.String(), "bindii_events"))
		}
	}
}
