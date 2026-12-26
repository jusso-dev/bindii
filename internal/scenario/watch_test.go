package scenario

import (
	"context"
	"testing"
	"time"
)

// The daemon loads the scenarios and does more before it watches them, and the
// system may drop events. A change must be noticed all the same.
func TestWatchNoticesWhatChangedBefore(t *testing.T) {
	t.Parallel() // it waits for a rescan
	dir := t.TempDir()
	writeScen(t, dir, "a.yaml", "local/a", 1, "log")
	l := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: "local"}}})
	if rep := l.Load(); byName(rep.Loaded, "local/a") == nil {
		t.Fatalf("not loaded: %v", rep.Errors)
	}
	writeScen(t, dir, "a.yaml", "local/a", 2, "block")
	got := make(chan LoadReport, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = l.Watch(ctx, 10*time.Millisecond, func(r LoadReport) { got <- r }) }()
	select {
	case r := <-got:
		if s := byName(r.Loaded, "local/a"); s == nil || s.Version != 2 {
			t.Fatalf("loaded %+v", s)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a change made before watching began is never loaded")
	}
	// Nothing has changed since, so nothing is loaded again.
	select {
	case <-got:
		t.Fatal("loaded again without a change")
	case <-time.After(6 * time.Second): // longer than a rescan takes to come round
	}
}

// Loads are applied in their order. Otherwise a slow one from before the
// operator disabled a scenario could switch it on again, until the next change.
func TestLoadsAreAppliedInOrder(t *testing.T) {
	dir := t.TempDir()
	writeScen(t, dir, "a.yaml", "local/a", 1, "log")
	o := LoaderOptions{Sources: []Source{{Dir: dir, Origin: "local"}}}
	l := NewLoader(o)
	var active LoadReport
	loaded, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{}, 2)
	go func() {
		l.Reload(func(r LoadReport) { // the watcher, held up between loading and applying
			close(loaded)
			<-release
			active = r
		})
		done <- struct{}{}
	}()
	<-loaded
	o.Disabled = []string{"local/a"}
	l.SetOptions(o)
	go func() {
		l.Reload(func(r LoadReport) { active = r }) // the operator's configuration
		done <- struct{}{}
	}()
	select {
	case <-done:
		t.Error("applied while an earlier load was still to be applied")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-done
	<-done
	if s := byName(active.Loaded, "local/a"); s == nil || !s.Disabled {
		t.Errorf("the scenario is active although it was disabled last: %+v", s)
	}
}
