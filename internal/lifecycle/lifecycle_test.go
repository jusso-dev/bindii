//go:build !windows

package lifecycle

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) add(s string) {
	r.mu.Lock()
	r.events = append(r.events, s)
	r.mu.Unlock()
}

func (r *recorder) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

func comp(r *recorder, name string, stopDelay time.Duration) Component {
	return Func{
		N:       name,
		StartFn: func(context.Context) error { r.add("start " + name); return nil },
		StopFn: func(ctx context.Context) error {
			select {
			case <-time.After(stopDelay):
			case <-ctx.Done():
				return ctx.Err()
			}
			r.add("stop " + name)
			return nil
		},
	}
}

func TestOrderAndContextCancel(t *testing.T) {
	r := &recorder{}
	g := &Group{Components: []Component{comp(r, "a", 0), comp(r, "b", 0)}, ShutdownTimeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	if err := g.Run(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"start a", "start b", "stop b", "stop a"}
	got := r.list()
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

// ignoreSignal arms a handler so a signal delivered before Run registers its
// own cannot kill the test binary.
func ignoreSignal(t *testing.T, sig os.Signal) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, sig)
	t.Cleanup(func() { signal.Stop(ch) })
}

func TestSIGTERMShutdownWithinTimeout(t *testing.T) {
	ignoreSignal(t, syscall.SIGTERM)
	r := &recorder{}
	g := &Group{Components: []Component{comp(r, "a", 10*time.Millisecond)}, ShutdownTimeout: time.Second}
	errc := make(chan error, 1)
	go func() { errc <- g.Run(context.Background()) }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
		if time.Since(start) > time.Second {
			t.Fatal("shutdown too slow")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no shutdown after SIGTERM")
	}
}

// After SIGTERM the components go on for the delay. SIGINT, from someone at a
// terminal, and a second signal end it.
func TestShutdownDelay(t *testing.T) {
	ignoreSignal(t, syscall.SIGTERM)
	ignoreSignal(t, os.Interrupt)
	const delay = 600 * time.Millisecond
	for name, c := range map[string]struct {
		signals []syscall.Signal
		waits   bool
	}{
		"SIGTERM":        {[]syscall.Signal{syscall.SIGTERM}, true},
		"SIGINT":         {[]syscall.Signal{syscall.SIGINT}, false},
		"SIGTERM, twice": {[]syscall.Signal{syscall.SIGTERM, syscall.SIGTERM}, false},
	} {
		r := &recorder{}
		var ended time.Time // when the context of the components was cancelled
		watch := Func{N: "watch", StartFn: func(ctx context.Context) error {
			context.AfterFunc(ctx, func() { r.add("cancelled") })
			return nil
		}, StopFn: func(context.Context) error { ended = time.Now(); return nil }}
		g := &Group{Components: []Component{watch, comp(r, "a", 10*time.Millisecond)}, ShutdownTimeout: time.Second, ShutdownDelay: delay}
		errc := make(chan error, 1)
		go func() { errc <- g.Run(context.Background()) }()
		time.Sleep(50 * time.Millisecond)
		start := time.Now()
		for _, s := range c.signals {
			if err := syscall.Kill(syscall.Getpid(), s); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if got := len(r.list()) == 1; got != c.waits {
			t.Errorf("%s: only started after 100 ms: %t, %v", name, got, r.list())
		}
		if err := <-errc; err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if took := ended.Sub(start); (took >= delay) != c.waits {
			t.Errorf("%s: stopped after %s", name, took)
		}
	}
}

func TestDrainTimeout(t *testing.T) {
	r := &recorder{}
	g := &Group{Components: []Component{comp(r, "slow", time.Hour)}, ShutdownTimeout: 50 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := g.Run(ctx)
	if !errors.Is(err, ErrDrainTimeout) {
		t.Fatalf("expected drain timeout, got %v", err)
	}
}

func TestStartFailureStopsStarted(t *testing.T) {
	r := &recorder{}
	bad := Func{N: "bad", StartFn: func(context.Context) error { return errors.New("boom") }}
	g := &Group{Components: []Component{comp(r, "a", 0), bad, comp(r, "c", 0)}, ShutdownTimeout: time.Second}
	if err := g.Run(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	got := r.list()
	if len(got) != 2 || got[1] != "stop a" {
		t.Fatalf("got %v", got)
	}
}

func TestSIGHUPReload(t *testing.T) {
	ignoreSignal(t, syscall.SIGHUP)
	reloaded := make(chan struct{}, 1)
	g := &Group{ShutdownTimeout: time.Second, OnReload: func() { reloaded <- struct{}{} }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = g.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reloaded:
	case <-time.After(2 * time.Second):
		t.Fatal("no reload on SIGHUP")
	}
}

type failing struct {
	Func
	ch chan error
}

func (f failing) Failed() <-chan error { return f.ch }

func TestComponentFailureTriggersShutdown(t *testing.T) {
	r := &recorder{}
	f := failing{Func: Func{N: "f"}, ch: make(chan error, 1)}
	g := &Group{Components: []Component{comp(r, "a", 0), f}, ShutdownTimeout: time.Second}
	go func() { time.Sleep(50 * time.Millisecond); f.ch <- errors.New("listener died") }()
	err := g.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "listener died") {
		t.Fatalf("got %v", err)
	}
	if got := r.list(); len(got) != 2 || got[1] != "stop a" {
		t.Fatalf("got %v", got)
	}
}
