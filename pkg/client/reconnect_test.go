package client_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/pkg/client"
)

// flaky accepts streams for a while (or answers status), and counts.
// flaky serves the Decision API and ends every stream after a short while,
// as a load balancer with a stream time limit does.
type flaky struct {
	mu        sync.Mutex
	snapshots int
	streams   []time.Time
	hold      time.Duration
	status    int
}

func (f *flaky) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/decisions" {
		f.mu.Lock()
		f.snapshots++
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(client.Delta{Cursor: 1})
		return
	}
	f.mu.Lock()
	f.streams = append(f.streams, time.Now())
	f.mu.Unlock()
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = fmt.Fprint(w, "id: 1\nevent: cursor\ndata: {\"cursor\":1}\n\n")
	w.(http.Flusher).Flush()
	select {
	case <-time.After(f.hold):
	case <-r.Context().Done():
	}
}

func runFlaky(t *testing.T, f *flaky, resync, d time.Duration) {
	t.Helper()
	srv := httptest.NewServer(f)
	defer srv.Close()
	c, err := client.New(client.Options{URL: srv.URL, Key: "k", Handler: client.NewMatcher(), Resync: resync})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	c.Run(ctx)
}

// A decision added and deleted while a bouncer was away must not come back
// when it catches up.
func TestDeletedDecisionIsNotResurrected(t *testing.T) {
	s := newServer(t)
	m := client.NewMatcher()
	c, err := client.New(client.Options{URL: s.srv.URL, Key: s.key, Handler: m, Resync: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	ip := netip.MustParseAddr
	block(t, s.store, decision.ScopeIP, "203.0.113.1")
	waitFor(t, func() bool { return m.Blocked(ip("203.0.113.1")) })

	s.setUp(false)
	time.Sleep(300 * time.Millisecond)
	d := block(t, s.store, decision.ScopeIP, "203.0.113.50") // a false positive
	if _, err := s.store.Delete(context.Background(), d.ID); err != nil {
		t.Fatal(err)
	}
	block(t, s.store, decision.ScopeIP, "203.0.113.2") // marks the end of the backlog
	s.setUp(true)
	waitFor(t, func() bool { return m.Blocked(ip("203.0.113.2")) })
	if m.Blocked(ip("203.0.113.50")) {
		t.Fatal("203.0.113.50 is blocked by the bouncer although its decision was deleted")
	}
}

func TestDeltaListsEachDecisionOnce(t *testing.T) {
	s := decision.NewStore(decision.Options{})
	var allowed atomic.Bool
	s.SetExempt(func(decision.Decision) (bool, []string) { return allowed.Load(), nil })
	cur := s.Cursor()
	d := block(t, s, decision.ScopeIP, "203.0.113.50")
	allowed.Store(true)
	s.Reexempt()
	delta, err := s.Changes(cur, decision.Filter{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range delta.New {
		if n.ID == d.ID {
			t.Fatalf("one delta reports decision %d as new and deleted; clients apply deletions first and keep it", d.ID)
		}
	}
}

func TestPeriodicResyncDespiteReconnects(t *testing.T) {
	t.Parallel()
	f := &flaky{hold: 300 * time.Millisecond}
	runFlaky(t, f, 500*time.Millisecond, 5*time.Second)
	if f.snapshots < 2 {
		t.Fatalf("%d snapshot in 5s with a 500ms resync interval (%d streams)", f.snapshots, len(f.streams))
	}
}

func TestBackoffResetsAfterSuccess(t *testing.T) {
	t.Parallel()
	f := &flaky{hold: 300 * time.Millisecond}
	runFlaky(t, f, time.Hour, 10*time.Second)
	var gaps []time.Duration
	for i := 1; i < len(f.streams); i++ {
		gaps = append(gaps, (f.streams[i].Sub(f.streams[i-1]) - f.hold).Round(100*time.Millisecond))
	}
	for _, g := range gaps {
		if g > 2*time.Second { // the first backoff is at most 1.5s
			t.Fatalf("time without a stream after each healthy connection: %v", gaps)
		}
	}
}

// A server that refuses the cursor of the snapshot it just sent must not
// be asked for one snapshot after another.
func TestRepeatedGoneBacksOff(t *testing.T) {
	t.Parallel()
	f := &flaky{status: http.StatusGone}
	runFlaky(t, f, time.Hour, time.Second)
	if f.snapshots > 5 {
		t.Fatalf("%d full snapshots fetched in one second", f.snapshots)
	}
}
