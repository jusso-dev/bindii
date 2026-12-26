package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
)

// An application may get a real page where a decoy is, long after the check
// at the start. The decoy must go, and whoever was held for it be let go,
// but not those who ran into another one.
func TestDecoyGivesWayToANewPage(t *testing.T) {
	var deployed, down atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case down.Load():
			w.WriteHeader(http.StatusBadGateway)
		case r.URL.Path == "/", deployed.Load() && r.URL.Path == "/mcp":
			_, _ = io.WriteString(w, "app "+r.URL.Path)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	cfg.Scoring.Enabled = false // the score of a hit fades within a minute
	srv, _ := startServer(t, cfg)
	d := srv.Deception()
	d.probeMu.Lock()
	d.recheckEvery = 50 * time.Millisecond
	d.probeMu.Unlock()
	base := "http://" + srv.Addrs()[0].String()
	waitFor(t, func() bool {
		d.probeMu.Lock()
		defer d.probeMu.Unlock()
		return len(d.clear) == len(d.decoyCfg)
	})
	held := func(ip string) bool {
		_, ok := d.Decisions().Lookup(clientFor(ip), "", time.Now(), decision.Skip{})
		return ok
	}
	getAs(t, base, "/mcp", "203.0.113.90", nil)
	getAs(t, base, "/.env", "203.0.113.91", nil)
	time.Sleep(300 * time.Millisecond) // checked again: still no page
	if !held("203.0.113.90") || !held("203.0.113.91") {
		t.Fatal("a client that hit a decoy is not held")
	}

	down.Store(true)
	deployed.Store(true)
	getAs(t, base, "/mcp", "203.0.113.92", nil)
	time.Sleep(200 * time.Millisecond)
	if !held("203.0.113.92") {
		t.Error("a decoy gave way while the application was down")
	}
	down.Store(false)
	waitFor(t, func() bool { return !held("203.0.113.92") })
	if _, body := getAs(t, base, "/mcp", "203.0.113.92", nil); !strings.Contains(body, "app /mcp") {
		t.Errorf("the client gets %.60q", body)
	}
	if _, body := getAs(t, base, "/mcp", "203.0.113.93", nil); !strings.Contains(body, "app /mcp") {
		t.Errorf("another client gets %.60q", body)
	}
	if !held("203.0.113.91") {
		t.Error("a client that hit another decoy was let go")
	}
}
