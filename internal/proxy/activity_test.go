package proxy

import (
	"net/netip"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/admin"
	"github.com/jusso-dev/bindii/internal/identity"
)

// Every detected request is recorded, so this is on the path of an attack.
func BenchmarkRecordDetection(b *testing.B) {
	a := newActivity(time.Now)
	rc := &RequestContext{ReceivedAt: time.Now(), Client: identity.Client{IP: netip.MustParseAddr("203.0.113.9")}, Intended: Action{Kind: ActionBlock, Scenario: "bindii/x", Reason: "test"}}
	for range recentEvents {
		a.observe(rc)
	}
	b.ReportAllocs()
	for b.Loop() {
		a.observe(rc)
	}
}

// Whatever is kept for speed, the last 500 events are what there is to see.
func TestRecentEventsAreTheLastOnes(t *testing.T) {
	a := newActivity(time.Now)
	first := a.seq + 1
	for i := range 3*recentEvents + 7 {
		client := "192.0.2.1"
		if i%100 == 0 {
			client = "192.0.2.2"
		}
		a.mu.Lock()
		a.addLocked(admin.Event{Kind: "detection", Client: client})
		a.mu.Unlock()
		last := first + uint64(i)
		// A client that reconnects gets what it missed, in order.
		if i%97 == 0 && i > 0 {
			after := last - uint64(min(i, 30))
			ch, stop := a.subscribe(after)
			for want := after + 1; want <= last; want++ {
				if ev := <-ch; ev.Seq != want {
					t.Fatalf("after %d events: event %d, want %d", i+1, ev.Seq-first, want-first)
				}
			}
			stop()
		}
		oldest := uint64(0)
		for _, ev := range append(a.forClient("192.0.2.2"), a.forClient("192.0.2.1")...) {
			if oldest == 0 || ev.Seq < oldest {
				oldest = ev.Seq
			}
		}
		if last-oldest >= recentEvents {
			t.Fatalf("after %d events, one from %d events ago is shown", i+1, last-oldest)
		}
	}
}
