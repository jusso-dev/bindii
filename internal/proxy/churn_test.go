package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/observe"
)

// TestChurn reloads a running server again and again while clients, bouncers
// and operators use it, and checks on every single request what must hold in
// each configuration and between any two:
//
//   - an allowlisted client is served although a decision blocks it;
//   - a block with enforce_in_shadow is enforced in every mode;
//   - a client that one configuration spares by shadow mode, and the other
//     by its allowlist, is spared throughout the switch, and bouncers are
//     never told to block it.
//
// The race detector checks the rest.
func TestChurn(t *testing.T) {
	const spared, blocked, paired = "198.51.100.7", "203.0.113.60", "203.0.113.70"
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real app") })
	up1, up2 := httptest.NewServer(app), httptest.NewServer(app)
	defer up1.Close()
	defer up2.Close()

	shadow := deceptionConfig(t, up1.URL, config.ModeShadow)
	shadow.Inspection.Budget = config.Duration(5 * time.Second) // an overrun would skip stages
	shadow.Inspection.CircuitBreaker.ErrorThreshold = 1000000
	shadow.DecisionAPI.Enabled = true
	shadow.Allowlist.VerifiedBots.Enabled = false
	shadow.Allowlist.CIDRs = []string{spared + "/32"}
	shadow.Observability.DecisionsLog.Enabled = true
	shadow.Observability.DecisionsLog.File = filepath.Join(t.TempDir(), "decisions.log")
	enforce := shadow
	enforce.Mode = config.ModeEnforce
	enforce.Upstream.URL = up2.URL
	enforce.Allowlist.CIDRs = []string{paired + "/32", spared + "/32"}
	enforce.Responses.GenericErrors = true
	enforce.Scoring.Thresholds.Block++
	enforce.Observability.DecisionsLog.Format = "cef"
	enforce.Rollback.MinRequests = 1000000

	p := newTestProvider(t, shadow)
	srv, err := NewServer(p, NewEngine(SettingsFromConfig(&shadow), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	base := "http://" + srv.Addrs()[0].String()
	store := srv.Deception().DecisionStore()
	addManual(t, store, spared, "block", false)
	addManual(t, store, blocked, "block", true)
	addManual(t, store, paired, "block", false)
	key, err := srv.keys.Add(context.Background(), "edge", decision.PermRead)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	api := srv.NewDecisionAPI()
	api.Register(mux)
	bouncers := httptest.NewServer(mux)
	defer bouncers.Close()
	defer api.Shutdown()

	running, stop := context.WithCancel(context.Background())
	defer stop()
	var wg sync.WaitGroup
	var requests atomic.Uint64
	loop := func(pause time.Duration, f func(i int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; running.Err() == nil; i++ {
				f(i)
				time.Sleep(pause)
			}
		}()
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 16}}
	get := func(ip, path string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, base+path, http.NoBody)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", "agent-"+ip+"/1.0")
		resp, err := client.Do(req)
		if err != nil {
			t.Errorf("%s from %s: %v", path, ip, err)
			return 0, ""
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		requests.Add(1)
		return resp.StatusCode, string(b)
	}
	for _, ip := range []string{spared, paired} {
		loop(0, func(int) {
			if code, body := get(ip, "/"); code != http.StatusOK || body != "real app" {
				t.Errorf("%s must be served, got %d", ip, code)
			}
		})
	}
	loop(0, func(int) {
		if code, _ := get(blocked, "/"); code != http.StatusForbidden {
			t.Errorf("%s must be blocked, got %d", blocked, code)
		}
	})
	// Clients that trip every stage, some of which leave early.
	for w := range 3 {
		loop(0, func(i int) {
			ip := fmt.Sprintf("192.0.2.%d", (i*7+w)%250+1)
			get(ip, []string{"/", "/.env", "/items/1?q=' OR 1=1", "/wp-login.php"}[i%4])
			ctx, cancel := context.WithCancel(context.Background())
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/slow", http.NoBody)
			req.Header.Set("X-Forwarded-For", ip)
			time.AfterFunc(time.Duration(i%5)*100*time.Microsecond, cancel)
			if resp, err := client.Do(req); err == nil {
				_ = resp.Body.Close()
			}
			cancel()
		})
	}
	loop(time.Millisecond, func(i int) { // an operator
		ip := fmt.Sprintf("192.0.2.%d", i%250+1)
		now := time.Now()
		if d, err := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: ip, Action: "block", Origin: decision.OriginManual,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Error(err)
		} else if i%2 == 0 {
			_, _ = store.Delete(context.Background(), d.ID)
		}
	})
	backend := NewAdminBackend(srv, "")
	loop(10*time.Millisecond, func(int) { // a dashboard and a metrics scraper
		_ = backend.Status(context.Background())
		observe.Default.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	})
	loop(time.Millisecond, func(int) { // a bouncer that reconnects
		req, _ := http.NewRequestWithContext(running, http.MethodGet, bouncers.URL+"/v1/decisions/stream", http.NoBody)
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := client.Do(req)
		if err != nil {
			if running.Err() == nil {
				t.Error(err)
			}
			return
		}
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(nil, 16<<20)
		for n := 0; n < 200 && sc.Scan(); n++ {
			var d decision.Delta
			data, ok := strings.CutPrefix(sc.Text(), "data:")
			if !ok || json.Unmarshal([]byte(data), &d) != nil {
				continue
			}
			for _, x := range d.New {
				if x.Value == spared || x.Value == paired {
					t.Errorf("a bouncer was told to block %s", x.Value)
				}
			}
		}
		_ = resp.Body.Close()
	})

	for i := range 40 {
		for n := requests.Load(); requests.Load() < n+20; {
			time.Sleep(time.Millisecond)
		}
		if i%2 == 0 {
			p.set(t, enforce)
		} else {
			p.set(t, shadow)
		}
	}
	stop()
	wg.Wait()
	if st := srv.Engine().Stats(); st.Panics != 0 || st.InspectionErrors != 0 {
		t.Errorf("stats: %+v", st)
	}

	// What is in the store at the end is what a restart finds.
	want := decisionSet(store)
	if err := srv.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv2, _ := startServer(t, shadow)
	if got := decisionSet(srv2.Deception().DecisionStore()); got != want {
		t.Errorf("after a restart:\n%s\nwant:\n%s", got, want)
	}
}

func decisionSet(s *decision.Store) string {
	list, _ := s.Snapshot(decision.Filter{IncludeShadow: true})
	lines := make([]string, 0, len(list))
	for _, d := range list {
		lines = append(lines, fmt.Sprint(d.ID, d.Scope, d.Value, d.Action, d.Origin, d.Shadow, d.EnforceInShadow, d.ExpiresAt.UnixNano()))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}
