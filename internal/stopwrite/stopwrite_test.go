package stopwrite

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type slowDeadline struct {
	*httptest.ResponseRecorder
	started  chan struct{}
	finished atomic.Bool
}

func (w *slowDeadline) SetWriteDeadline(time.Time) error {
	close(w.started)
	time.Sleep(50 * time.Millisecond)
	w.finished.Store(true)
	return nil
}

func TestReleaseWaitsForInterruption(t *testing.T) {
	w := &slowDeadline{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	release := When(ctx, http.NewResponseController(w))
	cancel()
	<-w.started
	release()
	if !w.finished.Load() {
		t.Fatal("released while the writer was in use")
	}
}

func TestReleaseBeforeInterruption(t *testing.T) {
	w := &slowDeadline{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	When(ctx, http.NewResponseController(w))()
	cancel()
	time.Sleep(20 * time.Millisecond)
	if w.finished.Load() {
		t.Fatal("writer used after release")
	}
}
