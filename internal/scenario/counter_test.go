package scenario

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// Events count together when one window holds them all, in whatever order
// their requests complete.
func TestCounterWindowsOfLateEvents(t *testing.T) {
	const y = "name: t/c\ntype: counter\nversion: 1\nfilter: 'evt.Status == 404'\nwindow: 60s\nthreshold: 4\ndecision: {action: block}\n"
	for name, c := range map[string]struct {
		at   []int
		want int
	}{
		"never four in a minute":           {[]int{100, 101, 102, 20}, 0},
		"a burst whose first ends last":    {[]int{101, 102, 103, 100}, 1},
		"a burst behind a later event":     {[]int{190, 100, 101, 102, 103}, 1},
		"a late event is not a second hit": {[]int{100, 130, 159, 98, 162}, 0},
	} {
		for kind, def := range map[string]string{"plain": y, "distinct": y + "distinct: evt.Path\n"} {
			e := engineWith(t, mustParse(t, def))
			fired := 0
			for i, sec := range c.at {
				fired += len(e.Process(ev("192.0.2.78", time.Duration(sec)*time.Second, fmt.Sprintf("/p%c", 'a'+i), 404), 0))
			}
			if fired != c.want {
				t.Errorf("%s, %s: %d matches, want %d", name, kind, fired, c.want)
			}
		}
	}
}

// A window includes both its ends.
func TestDistinctCounterWindowIsInclusive(t *testing.T) {
	s := mustParse(t, "name: t/c\ntype: counter\nversion: 1\nfilter: 'true'\ndistinct: evt.Path\nwindow: 60s\nthreshold: 2\ndecision: {action: block}\n")
	for _, at := range [][2]time.Duration{{0, time.Minute}, {time.Minute, 0}} {
		if ms := run(engineWith(t, s), ev("192.0.2.79", at[0], "/a", 200), ev("192.0.2.79", at[1], "/b", 200)); len(ms) != 1 {
			t.Errorf("events at %v: %d matches, want 1", at, len(ms))
		}
	}
}

type countedEvent struct {
	at   time.Duration
	path string
}

// most returns the largest number of events, or of distinct paths, that a
// window of the given length holds together with the event at.
func most(evs []countedEvent, at, window time.Duration, distinct bool) int {
	best := 0
	for _, from := range evs {
		if from.at > at || at-from.at > window {
			continue
		}
		n, paths := 0, map[string]bool{}
		for _, e := range evs {
			if e.at >= from.at && e.at-from.at <= window {
				n++
				paths[e.path] = true
			}
		}
		if distinct {
			n = len(paths)
		}
		best = max(best, n)
	}
	return best
}

// TestCountersAgainstModel checks, for random counters and traffic with late
// events, that one fires only when a window holds enough events, and whenever
// one that reaches back from the latest event does. Without distinct the window
// is only exact to one part in 32.
func TestCountersAgainstModel(t *testing.T) {
	modeltest.Simulation(t)
	first, end := modeltest.Seeds(t, 400)
	fired := 0
	for seed := first; seed < end; seed++ {
		r := rand.New(rand.NewPCG(uint64(seed), 17)) // #nosec G404 -- repeatable test input
		window, threshold, distinct := time.Duration(16+r.IntN(80))*time.Second, 2+r.IntN(6), seed%2 == 1
		var y strings.Builder
		fmt.Fprintf(&y, "name: t/c\ntype: counter\nversion: 1\nfilter: 'evt.Status == 404'\nwindow: %s\nthreshold: %d\ndecision: {action: log}\n", window, threshold)
		short, long := window*31/32-time.Second, window*33/32+time.Second
		if distinct {
			y.WriteString("distinct: evt.Path\n")
			short, long = window, window
		}
		e := engineWith(t, mustParse(t, y.String()))
		var seen, all []countedEvent
		now, latest := time.Duration(0), time.Duration(0)
		for range 150 {
			now += time.Duration(r.IntN(int(window) / 3))
			x := countedEvent{now, fmt.Sprintf("/p%c", 'a'+r.IntN(8))}
			if r.IntN(3) == 0 {
				x.at = max(0, now-time.Duration(r.IntN(int(2*window))))
			}
			latest = max(latest, x.at)
			seen, all = append(seen, x), append(all, x)
			// What the engine has to remember: each path when it was last
			// seen, or each event, as far back as the window goes.
			var kept []countedEvent
			for i, k := range seen {
				again := false
				for j, o := range seen {
					again = again || distinct && j != i && o.path == k.path && (o.at > k.at || o.at == k.at && j > i)
				}
				if latest-k.at <= short && (!again || i == len(seen)-1) {
					kept = append(kept, k)
				}
			}
			may := most(seen, x.at, long, distinct) >= threshold
			must := latest-x.at <= short && most(kept, x.at, short, distinct) >= threshold
			got := len(e.Process(ev("192.0.2.1", x.at, x.path, 404), 0)) > 0
			if got && !may || !got && must {
				t.Fatalf("seed %d: fired %v, but may %v and must %v\n%s\nevents: %v", seed, got, may, must, y.String(), all[max(0, len(all)-15):])
			}
			if got {
				seen = nil // it starts again
				fired++
			}
		}
	}
	if fired < end-first {
		t.Errorf("only %d matches: the test hardly tests anything", fired)
	}
}
