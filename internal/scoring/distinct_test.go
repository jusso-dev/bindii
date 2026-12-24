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
