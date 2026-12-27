package deception

import (
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Checks are made again and again if a decoy is hit, or an upstream is not there.
func TestProbeKeepsNoConnections(t *testing.T) {
	var open atomic.Int64
	up := httptest.NewUnstartedServer(http.NotFoundHandler())
	up.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed:
			open.Add(-1)
		}
	}
	up.Start()
	defer up.Close()
	decoys := []*Decoy{{Path: "/.env", Match: MatchExact}, {Path: "/wp-login.php", Match: MatchExact}}
	if res := ProbeUpstream(t.Context(), up.URL, "", decoys, nil, slog.New(slog.DiscardHandler)); len(res.Clear) != 2 || res.Silent || res.Alike {
		t.Fatal(res)
	}
	for start := time.Now(); open.Load() > 0; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%d connections stay", open.Load())
		}
	}
}
