package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/scoring"
)

func scoringConfig(t *testing.T, upstream string, mode string) config.Config {
	t.Helper()
	cfg := identityConfig(t, upstream)
	cfg.TLS = config.Defaults().TLS
	cfg.Mode = mode
	cfg.State.DataDir = t.TempDir()
	cfg.Inspection.Budget = config.Duration(50 * time.Millisecond) // race detector headroom
	// The scenario budget (200us by default) is easily exceeded on a slow
	// CI runner under -race, which would skip scenarios this test expects.
	cfg.Scenarios.Budget = config.Duration(50 * time.Millisecond)
	return cfg
}

type scoreRecorder struct {
	mu      sync.Mutex
	scores  []float64
	applied []Action
}

func (s *scoreRecorder) Observe(rc *RequestContext) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := rc.Annotations[AnnotationScoring].(scoring.Result); ok {
		s.scores = append(s.scores, r.Score)
	} else {
		s.scores = append(s.scores, -1)
	}
	s.applied = append(s.applied, rc.Applied)
}

// peak returns the highest score observed. Scoring state updates
// asynchronously, so under load a single request's score can lag; the
// peak shows whether the behaviour crossed a threshold.
func (s *scoreRecorder) peak() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := 0.0
	for _, v := range s.scores {
		m = max(m, v)
	}
	return m
}

// throughAfterHeld counts the requests that were let through after the first
// that was not.
func (s *scoreRecorder) throughAfterHeld() (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held := false
	for _, a := range s.applied {
		if a.Kind.Enforcing() {
			held = true
		} else if held {
			n++
		}
	}
	return n
}

func (s *scoreRecorder) last() (float64, Action, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.scores) == 0 {
		return 0, Action{}, 0
	}
	return s.scores[len(s.scores)-1], s.applied[len(s.applied)-1], len(s.scores)
}

var fuzzClient = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

// fuzz sends a probe-mutate-retry loop and waits for asynchronous
// observation to catch up between requests.
func fuzz(t *testing.T, url string, rec *scoreRecorder, n int) []int {
	t.Helper()
	var codes []int
	payloads := []string{`' OR 1=1--`, `%27%20OR%201%3D1--`, `%2527%2520OR`, `1/**/UNION/**/SELECT`, `SeLeCt * FrOm x`, `../../etc/passwd`, `..;/admin`, `<script>alert(1)</script>`}
	for i := 0; i < n; i++ {
		body := fmt.Sprintf(`{"q":%q,"n":"v%d"}`, payloads[i%len(payloads)], i)
		// Tarpitted responses drip slowly; read only the status line.
		resp, err := fuzzClient.Post(url+"/api/search", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		codes = append(codes, resp.StatusCode)
		deadline := time.Now().Add(2 * time.Second)
		for {
			if _, _, c := rec.last(); c > i {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("observation lagging")
			}
			time.Sleep(time.Millisecond)
		}
	}
	return codes
}

func TestScoringThroughProxyShadowAndEnforce(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusBadRequest) // the app rejects every payload
	}))
	defer up.Close()

	for _, mode := range []string{config.ModeShadow, config.ModeEnforce} {
		t.Run(mode, func(t *testing.T) {
			cfg := scoringConfig(t, up.URL, mode)
			// Scoring alone: a bundled scenario would tarpit the client after
			// a few requests, and the score would then rest on how fast the
			// tarpit answers (machine cadence), not on the attack.
			cfg.Scenarios.Bundled = false
			srv, _ := startServer(t, cfg)
			rec := &scoreRecorder{}
			srv.Engine().AddObserver(rec)
			codes := fuzz(t, "http://"+srv.Addrs()[0].String(), rec, 60)
			_, applied, _ := rec.last()
			if score := rec.peak(); score < cfg.Scoring.Thresholds.Challenge {
				t.Fatalf("fuzzing scored only %.1f", score)
			}
			switch mode {
			case config.ModeShadow:
				if !applied.Shadow || codes[len(codes)-1] != http.StatusBadRequest {
					t.Fatalf("shadow mode enforced: applied %+v code %d", applied, codes[len(codes)-1])
				}
			case config.ModeEnforce:
				if !applied.Kind.Enforcing() || codes[len(codes)-1] == http.StatusBadRequest {
					t.Fatalf("enforce mode did not act: applied %+v code %d", applied, codes[len(codes)-1])
				}
				// Nor does it let go of the client for the answers it gives itself.
				if through := rec.throughAfterHeld(); through > 0 {
					t.Errorf("%d requests got through after the first that was held", through)
				}
				if applied.Scenario != "bindii/behaviour-score" {
					t.Fatalf("scoring did not decide the action: %+v", applied)
				}
			}
			st := srv.Scoring().Engine.Stats()
			if st.Observed == 0 || st.Store.Entries == 0 {
				t.Fatalf("no events recorded: %+v", st)
			}
		})
	}
}

func TestScoringDoesNotAddResponseLatency(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	cfg := scoringConfig(t, up.URL, config.ModeShadow)
	srv, _ := startServer(t, cfg)
	// Saturate the queue: Enqueue must never block a response.
	eng := srv.Scoring().Engine
	ev := scoring.Event{Time: time.Now(), Path: "/"}
	for i := 0; i < 50000; i++ {
		eng.Enqueue(ev)
	}
	start := time.Now()
	for i := 0; i < 50; i++ {
		resp, err := http.Get("http://" + srv.Addrs()[0].String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if per := time.Since(start) / 50; per > 50*time.Millisecond {
		t.Fatalf("requests slowed to %s each with a full scoring queue", per)
	}
}

func TestScoringReloadDisables(t *testing.T) {
	cfg := testDefaults()
	cfg.State.DataDir = t.TempDir()
	e := NewEngine(SettingsFromConfig(&cfg), quietLog())
	svc := NewScoringService(&cfg, e, []byte("salt"), quietLog())
	defer func() { _ = svc.Close(context.Background()) }()
	cfg.Scoring.Enabled = false
	svc.Apply(&cfg)
	if svc.Engine.Settings().Enabled {
		t.Fatal("reload did not disable scoring")
	}
}

func TestScoringConfigMapping(t *testing.T) {
	cfg := testDefaults()
	cfg.Scoring.Keys = []string{"ip", "ja4", "asn"}
	cfg.Scoring.Weights.DecoyHit = 70
	s := ScoringSettingsFromConfig(&cfg)
	if len(s.Keys) != 3 || s.Keys[1] != scoring.KeyJA4 || s.Weights.DecoyHit != 70 || s.Thresholds.Block != 80 {
		t.Fatalf("%+v", s)
	}
}

// An oversized token is no session at all: truncating it would let two
// clients whose tokens share a prefix share a session.
func TestSessionTokenLimit(t *testing.T) {
	for _, cookie := range []string{"", "sid"} {
		for n, ok := range map[int]bool{1: true, maxSessionToken: true, maxSessionToken + 1: false} {
			tok := strings.Repeat("a", n)
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if cookie == "" {
				r.Header.Set("Authorization", tok)
			} else {
				r.Header.Set("Cookie", cookie+"="+tok)
			}
			if got := sessionToken(r, cookie); (got == tok) != ok || !ok && got != "" {
				t.Errorf("cookie %q, %d bytes: got %d bytes", cookie, n, len(got))
			}
		}
	}
}
