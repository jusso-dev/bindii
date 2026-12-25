package proxy

import (
	"sync"
	"sync/atomic"
	"time"
)

// breaker opens after threshold internal errors within window and stays
// open for cooldown. Errors are rare, so recording takes a mutex; the hot
// path check is a single atomic load.
type breaker struct {
	openUntil atomic.Int64 // unix nanos; zero when closed
	longest   atomic.Int64 // the cooldown, for isOpen, and a little more
	trips     atomic.Uint64

	mu        sync.Mutex
	threshold int
	window    time.Duration
	cooldown  time.Duration
	ring      []int64 // timestamps of recent errors
	next      int
	filled    int
}

func newBreaker(threshold int, window, cooldown time.Duration) *breaker {
	b := &breaker{}
	b.configure(threshold, window, cooldown)
	return b
}

func (b *breaker) configure(threshold int, window, cooldown time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if threshold < 1 {
		threshold = 1
	}
	if threshold != b.threshold {
		b.ring = make([]int64, threshold)
		b.next, b.filled = 0, 0
	}
	b.threshold, b.window, b.cooldown = threshold, window, cooldown
	// Requests and errors of the same moment are not in order: one may be
	// judged by a time just before the breaker opened.
	b.longest.Store(int64(cooldown + time.Second))
}

// isOpen reports whether inspection should be skipped at now. It never is for
// longer than the cooldown: if there is more left, the clock was set back.
func (b *breaker) isOpen(now time.Time) bool {
	u := b.openUntil.Load()
	if u == 0 {
		return false
	}
	left := u - now.UnixNano()
	return left > 0 && left <= b.longest.Load()
}

// record notes an internal error and reports whether this error opened the
// breaker.
func (b *breaker) record(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.isOpen(now) {
		return false
	}
	t := now.UnixNano()
	b.ring[b.next] = t
	b.next = (b.next + 1) % b.threshold
	if b.filled < b.threshold {
		b.filled++
	}
	if b.filled < b.threshold {
		return false
	}
	oldest := b.ring[b.next] // after advancing, next points at the oldest entry
	if t-oldest > int64(b.window) {
		return false
	}
	b.openUntil.Store(t + int64(b.cooldown))
	b.trips.Add(1)
	b.next, b.filled = 0, 0
	return true
}
