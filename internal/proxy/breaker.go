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
}

// isOpen reports whether inspection should be skipped at now.
func (b *breaker) isOpen(now time.Time) bool {
	u := b.openUntil.Load()
	return u != 0 && now.UnixNano() < u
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
