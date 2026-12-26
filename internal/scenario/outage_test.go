package scenario

import (
	"fmt"
	"slices"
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
		took          time.Duration // until a request is answered
		status        int
		new           bool // each time, not only the first
		within        int  // requests until a scenario acts, 0 if none does
	}{
		"visitor looks at six pages":            {10, 6, 8 * time.Second, 8 * time.Millisecond, 90 * time.Millisecond, 500, true, 0},
		"page that waits in vain":               {10, 6, 40 * time.Second, 50 * time.Millisecond, 30 * time.Second, 500, true, 0},
		"page that is out of date":              {10, 6, 8 * time.Second, 8 * time.Millisecond, 90 * time.Millisecond, 400, true, 0},
		"dashboard refreshes":                   {20, 30, 10 * time.Second, 4 * time.Millisecond, 90 * time.Millisecond, 500, false, 0},
		"dashboard over HTTP/1.1":               {20, 30, 10 * time.Second, 15 * time.Millisecond, 90 * time.Millisecond, 500, false, 0},
		"dashboard with wrong queries":          {20, 30, 5 * time.Second, 4 * time.Millisecond, 90 * time.Millisecond, 400, false, 0},
		"attacker, one after the other":         {1, 60, 2 * time.Second, 0, 50 * time.Millisecond, 400, true, 15},
		"attacker next door, 700 a second":      {1, 300, 1500 * time.Microsecond, 0, time.Millisecond, 400, true, 15},
		"attacker, 40 at a time without pause":  {1, 600, 5 * time.Millisecond, 0, 200 * time.Millisecond, 400, true, 160},
		"attacker, five at a time":              {5, 30, 5 * time.Second, 5 * time.Millisecond, 90 * time.Millisecond, 400, true, 50},
		"attacker, twenty at a time":            {20, 30, 10 * time.Second, 4 * time.Millisecond, 90 * time.Millisecond, 400, true, 100},
		"attacker, twenty at a time, 500 again": {20, 30, 10 * time.Second, 4 * time.Millisecond, 90 * time.Millisecond, 500, true, 100},
	} {
		e := bundled(t)
		s := scoring.NewEngine(scoring.DefaultSettings(), scoring.Options{SessionSalt: []byte("test")})
		at := time.Now().Add(-10 * time.Minute)
		n, acts, best := 0, 0, scoring.Result{}
		chased := false // each counts for itself, however fast the requests come
		for i := range c.times {
			for k := range c.atOnce {
				n++
				q := query(k, false)
				if c.new {
					q = query(i*c.atOnce+k, true)
				}
				x := scoring.Event{Time: at.Add(time.Duration(k) * c.gap), Took: c.took, Method: "POST", ContentType: "application/json", Status: c.status}
				x.SetText("/graphql", "", []byte(q))
				x.Client.IP, x.Client.CorrelationKey, x.Client.UserAgent = ev("198.51.100.77", 0, "/", 0).Client.IP, "browser", "Mozilla/5.0"
				if r := s.Score(&x); r.Score > best.Score {
					best = r
				}
				s.ObserveSync(x)
				got := acted(e.Process(&x, 0))
				if len(got) > 0 && acts == 0 {
					acts = n
				}
				chased = chased || slices.Contains(got, "bindii/agentic-error-feedback-chase")
			}
			at = at.Add(c.every)
		}
		if c.within == 0 && acts > 0 || c.within > 0 && (acts == 0 || acts > c.within) {
			t.Errorf("%s: acted on after %d requests, want %d at most, and none if 0", name, acts, c.within)
		}
		if c.within > 0 && c.every <= 2*time.Second && !chased {
			t.Errorf("%s: %d requests, and no error-feedback-chase", name, n)
		}
		if limit := scoring.DefaultSettings().Thresholds.Challenge; c.within == 0 && best.Score >= limit {
			t.Errorf("%s: score %.0f, %v", name, best.Score, best.Reasons)
		}
		_ = s.Close(t.Context())
	}
}

// An application that fails for every path is no reason to hold those who use
// it, although they get as many errors as somebody who looks for its files.
func TestFailingPathsAreNoEnumeration(t *testing.T) {
	name := func(i int) string { return kitchen[i%24] + "-" + kitchen[(i*7+i/24)%24] }
	for what, c := range map[string]struct {
		method        string
		path          func(i int) string
		status        int
		atOnce, times int
		every         time.Duration
	}{
		"photos are copied to a full disk":  {"PUT", func(i int) string { return "/dav/files/" + name(i) + ".heic" }, 500, 1, 200, 400 * time.Millisecond},
		"prices of all products on a page":  {"GET", func(i int) string { return "/api/products/" + name(i) + "/price" }, 500, 24, 6, 10 * time.Second},
		"somebody looks at every page":      {"GET", func(i int) string { return "/articles/" + name(i) }, 500, 1, 60, 3 * time.Second},
		"a page with ten parts, one a time": {"GET", func(i int) string { return "/api/" + name(i) }, 400, 10, 12, 5 * time.Second},
	} {
		e, n := bundled(t), 0
		for i := range c.times {
			for k := range c.atOnce {
				x := ev("203.0.113.9", time.Duration(i)*c.every+time.Duration(k)*8*time.Millisecond, "/", 0)
				x.Method, x.Took = c.method, 90*time.Millisecond
				x.SetText(c.path(n), "", nil)
				x.SetStatus(c.status)
				if got := acted(run(e, x)); len(got) > 0 {
					t.Fatalf("%s: held after %d requests by %v", what, n+1, got)
				}
				n++
			}
		}
	}
}
