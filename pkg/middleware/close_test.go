package middleware

import (
	"context"
	"log/slog"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// An application often gives its server and Bindii one deadline. When the
// server has used it up, Bindii must still end everything it runs.
func TestCloseAfterTheDeadlineLeavesNothingRunning(t *testing.T) {
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	leavesNothingRunning(t, func() {
		b, err := New(Options{Logger: slog.New(slog.DiscardHandler), UpstreamIsLocal: true})
		if err != nil {
			t.Fatal(err)
		}
		_ = b.Close(expired)
	})
}

// Nor may an instance that could not be made: the application may try again.
func TestFailedStartLeavesNothingRunning(t *testing.T) {
	leavesNothingRunning(t, func() {
		c := config.Defaults()
		c.Allowlist.CIDRFiles = []string{filepath.Join(t.TempDir(), "missing.txt")}
		if _, err := New(Options{Config: &c, Logger: slog.New(slog.DiscardHandler)}); err == nil {
			t.Fatal("started without its allowlist")
		}
	})
}

func leavesNothingRunning(t *testing.T, run func()) {
	t.Helper()
	run() // what is started once stays
	before := runtime.NumGoroutine()
	for range 10 {
		run()
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		after := runtime.NumGoroutine()
		if after <= before {
			return
		}
		if time.Now().After(end) {
			buf := make([]byte, 64<<10)
			t.Fatalf("%d goroutines after ten more instances, %d before:\n%s", after, before, buf[:runtime.Stack(buf, true)])
		}
	}
}
