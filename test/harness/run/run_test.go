package run

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/test/harness/actors"
)

func TestCheckTarget(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "https://[::1]:8443", "http://127.0.0.2"} {
		if err := CheckTarget(ok, false); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://203.0.113.10", "https://8.8.8.8/", "http://192.168.1.1", "http://10.1.2.3"} {
		if err := CheckTarget(bad, false); !errors.Is(err, ErrRemoteTarget) {
			t.Errorf("%s: %v", bad, err)
		}
		if err := CheckTarget(bad, true); err != nil {
			t.Errorf("%s with allow-remote: %v", bad, err)
		}
	}
	// The dial-time check refuses a non-loopback address even if a name
	// re-resolved after CheckTarget.
	if err := localOnlyControl("tcp4", "93.184.216.34:80", nil); !errors.Is(err, ErrRemoteTarget) {
		t.Errorf("dial check: %v", err)
	}
	if err := localOnlyControl("tcp4", "127.0.0.1:80", nil); err != nil {
		t.Errorf("dial check loopback: %v", err)
	}
	if err := CheckTarget("ftp://127.0.0.1", false); err == nil {
		t.Error("non-http target accepted")
	}
}

func TestProfilesParse(t *testing.T) {
	files, _ := filepath.Glob("../profiles/*.yaml")
	if len(files) < 3 {
		t.Fatalf("profiles: %v", files)
	}
	for _, f := range files {
		if _, err := LoadProfile(f); err != nil {
			t.Error(err)
		}
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(bad, []byte("name: x\nduration: 1m\nunknown: 1\n"), 0o600)
	if _, err := LoadProfile(bad); err == nil {
		t.Error("unknown profile key accepted")
	}
}

// A short run against an in-process Bindii produces a report, and the same
// seed builds the same actors.
func TestShortRun(t *testing.T) {
	if testing.Short() {
		t.Skip("runs Bindii and actors for a few seconds")
	}
	p := &Profile{Name: "smoke", Duration: "8s", Mode: "shadow", Seed: 3, Speed: 0.1,
		Actors: []actors.Spec{{Type: "browser", Count: 3}, {Type: "decoy_seeker", Count: 1}, {Type: "probe_mutate_retry", Count: 1}}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Execute(ctx, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	if b, err := os.ReadFile(res.RequestLog); err != nil || !strings.Contains(string(b), `"path":`) {
		t.Fatalf("full request log: %v", err)
	}
	r := res.Report
	if r.AdversarialActors != 2 || r.BenignActors != 3 || len(res.Requests) == 0 {
		t.Fatalf("report: %+v", r)
	}
	detected := map[string]bool{}
	for _, a := range r.Actors {
		detected[a.Type] = a.Detected
	}
	if !detected["decoy_seeker"] {
		t.Fatalf("decoy seeker not detected: %+v", r.Actors)
	}
	if r.FalsePositiveRate != 0 {
		t.Fatalf("false positives in a smoke run: %+v", r)
	}
	// The background population is labelled and none of it is flagged.
	if r.PopulationActors == 0 || r.PopulationFlagged != 0 {
		t.Fatalf("population: %d flagged of %d", r.PopulationFlagged, r.PopulationActors)
	}
	// Inspection overruns are counted from the in-process engine.
	if r.InspectedRequests == 0 {
		t.Fatal("inspected requests not reported")
	}
	// A bad inspection budget is refused.
	bad := *p
	bad.InspectionBudget = "soon"
	if _, err := Execute(ctx, &bad, Options{}); err == nil {
		t.Fatal("bad inspection_budget accepted")
	}
	// A bad mode override is refused.
	if _, err := Execute(ctx, p, Options{Mode: "loud"}); err == nil {
		t.Fatal("bad mode accepted")
	}
	// A remote target is refused before any traffic is sent.
	p2 := *p
	p2.Target = "http://203.0.113.10"
	if _, err := Execute(ctx, &p2, Options{}); !errors.Is(err, ErrRemoteTarget) {
		t.Fatalf("remote target: %v", err)
	}
}

func TestHeapTrend(t *testing.T) {
	flat := []Sample{{HeapMB: 90}}
	for i := 0; i < 40; i++ {
		flat = append(flat, Sample{HeapMB: 150 + float64(i%4)*40}) // sawtooth, same floor
	}
	flat = append(flat, Sample{HeapMB: 100})
	e, l := heapTrend(flat)
	if e != 150 || l != 150 || (LeakReport{HeapEarlyMinMB: e, HeapLateMinMB: l}).HeapLeaked() {
		t.Fatalf("flat: %v %v", e, l)
	}
	grow := []Sample{{HeapMB: 90}}
	for i := 0; i < 40; i++ {
		grow = append(grow, Sample{HeapMB: 100 + float64(i)*10}) // never released
	}
	grow = append(grow, Sample{HeapMB: 500})
	e, l = heapTrend(grow)
	if !(LeakReport{HeapEarlyMinMB: e, HeapLateMinMB: l}).HeapLeaked() {
		t.Fatalf("growing heap not flagged: %v -> %v", e, l)
	}
	if e, l := heapTrend(grow[:MinTrendSamples+1]); e != 0 || l != 0 {
		t.Fatal("trend from too few samples")
	}
}

// Connections that are kept for a while are no leak, and what never ends is one.
func TestSettledWaitsForWhatEnds(t *testing.T) {
	for name, c := range map[string]struct {
		ends time.Duration // of 200 goroutines
		want bool
	}{
		"kept for a while": {4 * time.Second, false},
		"never ends":       {time.Hour, true},
	} {
		before, stop := runtime.NumGoroutine(), make(chan struct{})
		for range 200 {
			go func() {
				select {
				case <-time.After(c.ends):
				case <-stop:
				}
			}()
		}
		after := settled(func() {}, time.Now(), before, 8*time.Second)
		if got := (LeakReport{GoroutinesBefore: before, GoroutinesAfter: after.Goroutines}).Leaked(); got != c.want {
			t.Errorf("%s: a leak %t, %d goroutines and %d before", name, got, after.Goroutines, before)
		}
		close(stop)
		time.Sleep(50 * time.Millisecond)
	}
}
