package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

type matchRecorder struct {
	mu sync.Mutex
	ms []scenario.Match
}

func (m *matchRecorder) Matched(x scenario.Match) {
	m.mu.Lock()
	m.ms = append(m.ms, x)
	m.mu.Unlock()
}

func (m *matchRecorder) names() map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int{}
	for _, x := range m.ms {
		out[x.Scenario]++
	}
	return out
}

func TestScenariosThroughProxyAndHotReload(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer up.Close()
	local := t.TempDir()
	cfg := scoringConfig(t, up.URL, config.ModeShadow)
	cfg.Scenarios.Dirs = []string{local}
	cfg.Scenarios.FeedDirs = nil
	srv, _ := startServer(t, cfg)
	rec := &matchRecorder{}
	srv.Scenarios().AddSink(rec)
	base := "http://" + srv.Addrs()[0].String()
	get := func(p string) {
		resp, err := http.Get(base + p)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	for _, p := range []string{"/.env", "/.git/config", "/backup.zip"} {
		get(p)
	}
	waitFor(t, func() bool { return rec.names()["bindii/secret-file-recon"] == 1 })

	// Hot reload: a new local scenario is picked up without a restart.
	y := "name: local/teapot\ntype: trigger\nversion: 1\nfilter: 'evt.Path == \"/teapot\"'\ndecision: {action: log}\n"
	if err := os.WriteFile(filepath.Join(local, "teapot.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		get("/teapot")
		if rec.names()["local/teapot"] > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new scenario not loaded")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if rep := srv.Scenarios().Report(); len(rep.Loaded) < 12 {
		t.Fatalf("loaded %d", len(rep.Loaded))
	}
}

func TestScenariosRunWithScoringDisabled(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer up.Close()
	cfg := scoringConfig(t, up.URL, config.ModeShadow)
	cfg.Scoring.Enabled = false
	cfg.Scenarios.Dirs, cfg.Scenarios.FeedDirs = nil, nil
	srv, _ := startServer(t, cfg)
	rec := &matchRecorder{}
	srv.Scenarios().AddSink(rec)
	resp, err := http.Get("http://" + srv.Addrs()[0].String() + "/.env")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	waitFor(t, func() bool { return rec.names()["bindii/secret-file-recon"] == 1 })
}

// Settings for a scenario that does not exist are in the log once, not at
// each change of a file.
func TestUnknownScenarioNamesAreLoggedOnce(t *testing.T) {
	var logged bytes.Buffer
	s := &ScenarioService{Engine: scenario.NewEngine(scenario.EngineOptions{}), log: slog.New(slog.NewTextHandler(&logged, nil))}
	l := scenario.NewLoader(scenario.LoaderOptions{Disabled: []string{"bindii/typo"}, Log: quietLog()})
	s.apply(l.Load())
	s.apply(l.Load())
	l.SetOptions(scenario.LoaderOptions{Disabled: []string{"bindii/typo", "bindii/other"}})
	s.apply(l.Load())
	for name, want := range map[string]int{"bindii/typo": 1, "bindii/other": 1} {
		if n := strings.Count(logged.String(), name); n != want {
			t.Errorf("%s: %d lines, want %d:\n%s", name, n, want, logged.String())
		}
	}
}

// state.max_memory_mb is for the scenarios as well.
func TestScenariosKeepToTheMemoryLimit(t *testing.T) {
	for mb, want := range map[int]bool{32: true, 1024: false} {
		cfg := config.Defaults()
		cfg.State.MaxMemoryMB = mb
		eng := NewEngine(SettingsFromConfig(&cfg), quietLog())
		score := NewScoringService(&cfg, eng, []byte("salt"), quietLog())
		s := NewScenarioService(&cfg, eng, score, quietLog())
		for i := range 9000 {
			ev := scoring.Event{Time: time.Unix(1_800_000_000, int64(i)), Method: "GET", Status: 404, Path: "/x",
				Client: identity.Client{IP: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), CorrelationKey: fmt.Sprint(i)}} // #nosec G115 -- bytes of a counter
			for n := range 9 {
				ev.Path = fmt.Sprintf("/page-%c", 'a'+n)
				s.Engine.Process(&ev, 0)
			}
		}
		if got := s.Engine.Stats().Evicted > 0; got != want {
			t.Errorf("%d MB: %t", mb, got)
		}
		_ = s.Close(context.Background())
		_ = score.Engine.Close(context.Background())
	}
}
