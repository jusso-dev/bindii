package scoring

import (
	"fmt"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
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

// A request is recorded when it completes, as of its arrival. Requests that
// are kept open for minutes must not get round the limit on the session keys
// of one address: each could push another client's history out of the store.
func TestSlowRequestsDoNotChurnSessions(t *testing.T) {
	s := NewStore(StoreOptions{MaxEntries: 1000, Shards: 1, MaxSessionsPerIP: 4})
	start := t0.Truncate(time.Minute)
	record := func(arrived time.Duration, tok string) {
		ev := Event{Time: start.Add(arrived), Client: client("192.0.2.1", ""), Path: "/", SessionKey: tok}
		s.Observe(&ev, []Key{{KeyIP, "192.0.2.1"}, {KeySession, tok}})
	}
	for i := range 200 {
		record(3*time.Minute, "a quick request")
		record(time.Duration(i%3)*time.Minute, fmt.Sprint("slow request ", i))
	}
	if n := s.Stats().ByKind[KeySession]; n > 5 {
		t.Fatalf("one address has %d session keys, with a limit of 4", n)
	}
}

// The hash of a payload is public, so a client can try payloads until it has
// many whose hashes look alike. They must count as different all the same.
func TestChosenPayloadsAreCounted(t *testing.T) {
	modeltest.Simulation(t)
	s := NewStore(StoreOptions{MaxEntries: 100})
	k := Key{KeyIP, "192.0.2.1"}
	const want = 100
	for i, n := 0, 0; n < want; i++ {
		word := []byte("q=")
		for x := i; x > 0 || len(word) == 2; x /= 26 {
			word = append(word, byte('a'+x%26))
		}
		ev := Event{Time: t0, Client: client(k.Val, ""), Method: "GET"}
		ev.SetText("/search", string(word), nil)
		if ev.PayloadHash%sketchBits != 7 {
			continue
		}
		n++
		s.Observe(&ev, []Key{k})
	}
	got, _ := s.GetAt(k, t0)
	if got.DistinctSigs < want*8/10 {
		t.Fatalf("%d different payloads counted as %d", want, got.DistinctSigs)
	}
}
