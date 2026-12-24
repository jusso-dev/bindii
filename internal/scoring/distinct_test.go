package scoring

import (
	"fmt"
	"testing"
	"time"
)

// A request is scored as of its arrival. If another request of the same
// client from the next minute was recorded first (the first one had a slow
// body), every distinct count reads as zero instead of the previous
// generation's.
func TestDistinctCountsAcrossMinute(t *testing.T) {
	s := newSim(t)
	c := client("192.0.2.1", "k")
	start := t0.Truncate(time.Minute)
	for i := 0; i < 50; i++ {
		x := req(c, "GET", fmt.Sprintf("/page-%c%c", 'a'+i%26, 'a'+i/26), "", "", 404)
		x.Time = start.Add(time.Duration(i) * time.Second)
		s.e.ObserveSync(x)
	}
	held := req(c, "POST", "/api", "", "x", 0)
	held.Time = start.Add(59 * time.Second)
	before := s.e.Score(&held).Score
	next := req(c, "GET", "/next", "", "", 404)
	next.Time = start.Add(60 * time.Second)
	s.e.ObserveSync(next)
	after := s.e.Score(&held).Score
	if after < before {
		t.Fatalf("the same request scores %v, then %v once one request from the next minute is recorded", before, after)
	}
}

// One client's keys must not push each other out, whichever shards they
// fall into, and a small store keeps to its limit.
func TestSmallStoreHoldsOneClient(t *testing.T) {
	for _, limit := range []int{1, 8, 20, 100, 1000} {
		for range 100 { // the hash seed differs each time
			s := NewStore(StoreOptions{MaxEntries: limit})
			if s.Capacity() > max(limit, maxKinds) {
				t.Fatalf("capacity %d with a limit of %d", s.Capacity(), limit)
			}
			c := client("198.51.100.9", "corr")
			keys := []Key{{KeyIP, "198.51.100.9"}, {KeyCorrelation, "corr"}, {KeySession, "s"}, {KeyPrefix, "198.51.100.0/24"}}
			s.Observe(&Event{Time: time.Now(), Client: c, Path: "/"}, keys)
			for _, k := range keys {
				if _, ok := s.Get(k); !ok {
					t.Fatalf("limit %d: %s key evicted by the client's others", limit, k.Kind)
				}
			}
		}
	}
}
