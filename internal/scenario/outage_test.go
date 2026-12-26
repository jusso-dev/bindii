package scenario

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// While part of an application is down, or a page does not fit it any longer,
// all that the page asks for fails: a dozen different queries at once. Its
// visitors must not be held up on top of that. Whoever tries things out goes on
// with new ones, one after the other or in batches.
func TestPagesDuringAnOutage(t *testing.T) {
	words := strings.Fields("viewer cart orders reviews products banners stock prices wishlist messages badges stores offers search menu footer profile address coupons returns")
	query := func(i int, unique bool) string {
		w := func(k int) string { return words[(i*7+k*3+i/20)%20] }
		arg := "first"
		if unique {
			arg = fmt.Sprintf("after%c%c%c", 'a'+i%26, 'a'+i/26%26, 'a'+i*7%26)
		}
		return fmt.Sprintf(`{"query":"query %s%s { %s(%s: 10) { id %s { name %s } } }"}`, w(0), w(1), w(2), arg, w(3), w(4))
	}
	for name, c := range map[string]struct {
		atOnce, times int
		every, gap    time.Duration
		status        int
		new           bool // each time, not only the first
		within        int  // requests until a scenario acts, 0 if none does
	}{
		"visitor looks at six pages":            {10, 6, 8 * time.Second, 8 * time.Millisecond, 500, true, 0},
		"page that is out of date":              {10, 6, 8 * time.Second, 8 * time.Millisecond, 400, true, 0},
		"dashboard refreshes":                   {20, 30, 10 * time.Second, 5 * time.Millisecond, 500, false, 0},
		"dashboard over HTTP/1.1":               {20, 30, 10 * time.Second, 60 * time.Millisecond, 500, false, 0},
		"dashboard with wrong queries":          {20, 30, 5 * time.Second, 5 * time.Millisecond, 400, false, 0},
		"attacker, one after the other":         {1, 60, 2 * time.Second, 0, 400, true, 15},
		"attacker, 20 a second":                 {1, 300, 50 * time.Millisecond, 0, 400, true, 35},
		"attacker, 100 a second":                {1, 300, 10 * time.Millisecond, 0, 400, true, 70},
		"attacker, five at a time":              {5, 30, 5 * time.Second, 5 * time.Millisecond, 400, true, 50},
		"attacker, twenty at a time":            {20, 30, 10 * time.Second, 5 * time.Millisecond, 400, true, 100},
		"attacker, twenty at a time, 500 again": {20, 30, 10 * time.Second, 5 * time.Millisecond, 500, true, 100},
	} {
		e := bundled(t)
		s := scoring.NewEngine(scoring.DefaultSettings(), scoring.Options{SessionSalt: []byte("test")})
		at := time.Now().Add(-10 * time.Minute)
		n, acts, best := 0, 0, scoring.Result{}
		for i := range c.times {
			for k := range c.atOnce {
				n++
				q := query(k, false)
				if c.new {
					q = query(i*c.atOnce+k, true)
				}
				x := scoring.Event{Time: at.Add(time.Duration(k) * c.gap), Method: "POST", ContentType: "application/json", Status: c.status}
				x.SetText("/graphql", "", []byte(q))
				x.Client.IP, x.Client.CorrelationKey, x.Client.UserAgent = ev("198.51.100.77", 0, "/", 0).Client.IP, "browser", "Mozilla/5.0"
				if r := s.Score(&x); r.Score > best.Score {
					best = r
				}
				s.ObserveSync(x)
				if got := acted(e.Process(&x, 0)); len(got) > 0 && acts == 0 {
					acts = n
				}
			}
			at = at.Add(c.every)
		}
		if c.within == 0 && acts > 0 || c.within > 0 && (acts == 0 || acts > c.within) {
			t.Errorf("%s: acted on after %d requests, want %d at most, and none if 0", name, acts, c.within)
		}
		if limit := scoring.DefaultSettings().Thresholds.Challenge; c.within == 0 && best.Score >= limit {
			t.Errorf("%s: score %.0f, %v", name, best.Score, best.Reasons)
		}
		_ = s.Close(t.Context())
	}
}
