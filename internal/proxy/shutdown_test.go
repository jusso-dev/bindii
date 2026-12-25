package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/collab"
	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/rollout"
)

// A client that stays connected until the drain deadline (a stream, a slow
// download) must not cost what was to be saved after the drain.
func TestStopSavesStateAfterAnOverrunDrain(t *testing.T) {
	held, release := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			close(held)
			<-release
		}
	}))
	defer up.Close()
	defer close(release)
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	cfg.Collab.Enabled, cfg.Collab.ShareSignals, cfg.Collab.Endpoint = true, true, "https://collab.example.org/v1"
	cfg.Collab.ReceiveCommunityFeed = false
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	getAs(t, base, "/", "203.0.113.70", nil)
	srv.collab.Client.Report(collab.Observation{IP: "203.0.113.70", Decoy: "/.env", Evidence: collab.EvidenceDecoyHit, ObservedAt: time.Now()})
	go func() {
		if resp, err := http.Get(base + "/stream"); err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-held

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := srv.Stop(ctx); err == nil {
		t.Fatal("the drain was meant to overrun")
	}
	if rep, ok, err := rollout.LoadReport(cfg.State.DataDir); err != nil || !ok || rep.Requests == 0 {
		t.Errorf("shadow report not saved: %v, %v, %d requests", ok, err, rep.Requests)
	}
	if st, err := rollout.LoadState(cfg.State.DataDir); err != nil || st.UpdatedAt.IsZero() {
		t.Errorf("rollout state not saved: %+v, %v", st, err)
	}
	again, err := collab.NewClient(collab.Options{Endpoint: cfg.Collab.Endpoint, ReadOnly: true,
		NodeKeyFile: filepath.Join(cfg.State.DataDir, "collab", "node.key"), QueueFile: filepath.Join(cfg.State.DataDir, "collab", "queue.json")})
	if err != nil {
		t.Fatal(err)
	}
	if n := again.Status().Queued; n != 1 {
		t.Errorf("%d signals saved, want 1", n)
	}
}
