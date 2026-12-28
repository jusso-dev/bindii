package scenario

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/jusso-dev/bindii/internal/modeltest"
	"github.com/jusso-dev/bindii/internal/scoring"
)

type modelStep struct {
	kind        string
	count       int
	window, gap time.Duration
	// bucket, for a step counted in buckets, is the width of one. Events less
	// than that before the one that continues the run count with it, if an
	// event of the step before them continues one (see followsRun): a bucket
	// does not know the order of its events.
	bucket time.Duration
}

type modelEvent struct {
	kind string
	at   time.Duration
}

// sequencePossible searches exhaustively for a way in which events end, with
// the last one, a sequence as docs/scenarios.md describes it.
func sequencePossible(steps []modelStep, window time.Duration, ev []modelEvent) bool {
	// ends[k] lists the starts of what step i can complete at event k.
	ends := make([][]time.Duration, len(ev))
	for i, s := range steps {
		// cont[a] lists the starts of the runs that event a can continue as
		// the first event of step i.
		cont := make([][]time.Duration, len(ev))
		for a := range ev {
			if ev[a].kind != s.kind {
				continue
			}
			if i == 0 {
				cont[a] = []time.Duration{ev[a].at}
				continue
			}
			for c := a - 1; c >= 0; c-- { // where the step before completed
				if len(ends[c]) == 0 {
					continue
				}
				last := ev[c].at // its last event before a
				for j := c; j < a; j++ {
					if ev[j].kind == steps[i-1].kind {
						last = ev[j].at
					}
				}
				if s.gap <= 0 || ev[a].at-last <= s.gap {
					cont[a] = append(cont[a], ends[c]...)
				}
			}
		}
		next := make([][]time.Duration, len(ev))
		for k, e := range ev {
			if e.kind != s.kind {
				continue
			}
			n := 0
			for f := k; f >= 0; f-- { // the first event counted
				if ev[f].kind != s.kind {
					continue
				}
				if s.window > 0 && e.at-ev[f].at > s.window {
					break
				}
				if n++; n < s.count {
					continue
				}
				next[k] = append(next[k], cont[f]...)
				if s.bucket > 0 && i > 0 && followsRun(ev, cont, f, s.window) {
					for a := f + 1; a <= k && ev[a].at-ev[f].at < s.bucket; a++ {
						next[k] = append(next[k], cont[a]...)
					}
				}
			}
			next[k] = slices.DeleteFunc(next[k], func(start time.Duration) bool { return window > 0 && e.at-start > window })
			slices.Sort(next[k])
			next[k] = slices.Compact(next[k])
		}
		ends = next
	}
	return len(ends[len(ev)-1]) > 0
}

// followsRun reports whether an earlier event of the step, within its
// window, continues a run, as one must for a bucket to count event f at all.
func followsRun(ev []modelEvent, cont [][]time.Duration, f int, window time.Duration) bool {
	for g := f - 1; g >= 0 && (window <= 0 || ev[f].at-ev[g].at <= window); g-- {
		if len(cont[g]) > 0 {
			return true
		}
	}
	return false
}

// scaled gives every step's window n/32 of its length, and one to steps that
// only have the sequence's.
func scaled(steps []modelStep, window time.Duration, n int) []modelStep {
	out := slices.Clone(steps)
	for i := range out {
		if window > 0 && (out[i].window <= 0 || out[i].window > window) {
			out[i].window = window
		}
		out[i].window = out[i].window * time.Duration(n) / 32
	}
	return out
}

// TestSequencesAgainstExhaustiveSearch checks, for random sequences and
// traffic, that the engine finds a sequence exactly when there is one. For
// steps counted in buckets, as those with large counts are, it must not miss
// one, and may be off by the events of one bucket.
func TestSequencesAgainstExhaustiveSearch(t *testing.T) {
	modeltest.Simulation(t)
	first, end := modeltest.Seeds(t, 300)
	fired := 0
	for seed := first; seed < end; seed++ {
		r := rand.New(rand.NewPCG(uint64(seed), 5)) // #nosec G404 -- repeatable test input
		var steps []modelStep
		var y strings.Builder
		window := time.Duration(r.IntN(3)*20) * time.Second
		fmt.Fprintf(&y, "name: t/seq\nversion: 1\ntype: sequence\ngroupby: evt.Client.IP\n")
		if window > 0 {
			fmt.Fprintf(&y, "window: %s\n", window)
		}
		y.WriteString("steps:\n")
		for i := range 2 + r.IntN(3) {
			s := modelStep{kind: string(rune('a' + r.IntN(3))), count: 1 + r.IntN(3)}
			fmt.Fprintf(&y, "  - filter: evt.Path == \"/%s\"\n    count: %d\n", s.kind, s.count)
			if r.IntN(2) == 0 {
				s.window = time.Duration(5+r.IntN(20)) * time.Second
				fmt.Fprintf(&y, "    window: %s\n", s.window)
			}
			if i > 0 && r.IntN(2) == 0 {
				s.gap = time.Duration(3+r.IntN(15)) * time.Second
				fmt.Fprintf(&y, "    max_gap: %s\n", s.gap)
			}
			steps = append(steps, s)
		}
		y.WriteString("decision: {scope: ip, action: log, duration: 1m}\n")
		sc := mustParse(t, y.String())
		buckets := seed%2 == 1
		for i := range sc.steps {
			sc.steps[i].exact = !buckets
		}
		e := engineWith(t, sc)
		var seen []modelEvent
		at := time.Duration(0)
		for range 60 {
			at += time.Duration(r.IntN(6000)) * time.Millisecond
			seen = append(seen, modelEvent{kind: string(rune('a' + r.IntN(4))), at: at})
			got := len(run(e, ev("192.0.2.1", at, "/"+seen[len(seen)-1].kind, 200))) > 0
			must := sequencePossible(steps, window, seen)
			may := must
			if buckets {
				must = sequencePossible(scaled(steps, window, 31), window*31/32, seen)
				// The events of a bucket count from its latest start, so the
				// whole may have begun earlier than the engine takes it to,
				// and a step may count events of its first bucket that came
				// before the one that continued the run (seed 1401771).
				loose, within := scaled(steps, window, 33), scaled(steps, window, 32)
				for i := range loose {
					loose[i].bucket = within[i].window / ringBuckets
				}
				may = sequencePossible(loose, 0, seen)
			}
			if must && !got || got && !may {
				t.Fatalf("seed %d (buckets: %v): fired %v, must %v, may %v\n%s\n%v", seed, buckets, got, must, may, y.String(), seen)
			}
			if got {
				fired++
				seen = nil // each match starts afresh
			}
		}
	}
	if n := end - first; n > 50 && fired < n {
		t.Fatalf("only %d sequences in %d runs: the test proves little", fired, n)
	}
}

// An attacker who knows a sequence may begin one early and leave it, so that
// its window ends in the middle of the real one.
func TestAbandonedSequenceDoesNotHideAnother(t *testing.T) {
	for _, count := range []int{1, 5, 300} { // 300 are counted in buckets
		s := mustParse(t, fmt.Sprintf(`
name: t/chain
version: 1
type: sequence
window: 30m
steps:
  - {filter: "evt.Path == '/recon'", count: %d, window: 5m}
  - {filter: "evt.Path == '/exploit'"}
  - {filter: "evt.Path == '/exfiltrate'"}
decision: {action: block, duration: 1h, scope: ip}
`, count))
		attack := func(at time.Duration, paths ...string) (evs []*scoring.Event) {
			for _, p := range paths {
				n := 1
				if p == "/recon" {
					n = count
				}
				for range n {
					evs = append(evs, ev("192.0.2.1", at, p, 200))
					at += 100 * time.Millisecond
				}
			}
			return evs
		}
		decoy := attack(0, "/recon", "/exploit")
		real1, real2 := attack(29*time.Minute, "/recon"), attack(31*time.Minute, "/exploit", "/exfiltrate")
		if n := len(run(engineWith(t, s), append(slices.Clone(real1), real2...)...)); n != 1 {
			t.Fatalf("control, count %d: fired %d times", count, n)
		}
		if n := len(run(engineWith(t, s), append(append(decoy, real1...), real2...)...)); n != 1 {
			t.Errorf("count %d: fired %d times after an abandoned attempt", count, n)
		}
		if n := len(run(engineWith(t, s), append(real1[1:], real2...)...)); n != 0 {
			t.Errorf("count %d: fired with one event too few", count)
		}
	}
}

// The two traces by which a review found that steps with large counts were
// still tied to the earliest event.
func TestStaleEventsDoNotSpoilLargeCounts(t *testing.T) {
	rule := func(first, second int) *Scenario {
		return mustParse(t, fmt.Sprintf(`
name: t/chain
version: 1
type: sequence
window: 30m
steps:
  - {filter: "evt.Path == '/one'", count: %d}
  - {filter: "evt.Path == '/two'", count: %d}
decision: {action: block, duration: 1h, scope: ip}
`, first, second))
	}
	burst := func(at time.Duration, path string, n int) (evs []*scoring.Event) {
		for i := range n {
			evs = append(evs, ev("192.0.2.1", at+time.Duration(i)*100*time.Millisecond, path, 200))
		}
		return evs
	}
	var stale []*scoring.Event
	for _, b := range [][]*scoring.Event{burst(0, "/one", 1), burst(time.Second, "/two", 1), burst(10*time.Hour, "/one", 1), burst(10*time.Hour+time.Second, "/two", 300)} {
		stale = append(stale, b...)
	}
	if n := len(run(engineWith(t, rule(1, 300)), stale...)); n != 1 {
		t.Errorf("a try from ten hours before: fired %d times", n)
	}
	early := append(append(burst(0, "/one", 1), burst(29*time.Minute, "/one", 300)...), burst(31*time.Minute, "/two", 1)...)
	if n := len(run(engineWith(t, rule(300, 1)), early...)); n != 1 {
		t.Errorf("one early event: fired %d times", n)
	}
}

// Replayed events may have no time, which is before the epoch.
func TestSequenceBeforeTheEpoch(t *testing.T) {
	s := mustParse(t, `
name: t/chain
version: 1
type: sequence
window: 1m
steps:
  - {filter: "evt.Path == '/one'", count: 300}
  - {filter: "evt.Path == '/two'"}
decision: {action: block, duration: 1h, scope: ip}
`)
	e := engineWith(t, s)
	n := 0
	for i := range 301 {
		x := ev("192.0.2.1", 0, "/one", 200)
		if i == 300 {
			x = ev("192.0.2.1", 0, "/two", 200)
		}
		x.Time = time.Time{}
		n += len(run(e, x))
	}
	if n != 1 || e.Stats().Panics != 0 {
		t.Fatalf("fired %d times, %d panics", n, e.Stats().Panics)
	}
}

// What a group may keep is bounded, whatever a client sends.
func TestSequenceStateIsBounded(t *testing.T) {
	for _, last := range []int{MaxHitsPerGroup / MaxSteps, MaxHitsPerGroup} {
		testSequenceState(t, last)
	}
}

func testSequenceState(t *testing.T, count int) {
	var y strings.Builder
	y.WriteString("name: t/long\nversion: 1\ntype: sequence\nwindow: 1h\ndecision: {action: log, duration: 1m, scope: ip}\nsteps:\n")
	for range MaxSteps - 1 {
		fmt.Fprintf(&y, "  - {filter: \"evt.Path != ''\", count: %d}\n", count)
	}
	y.WriteString("  - {filter: \"evt.Path == '/never'\"}\n")
	s := mustParse(t, y.String())
	e := engineWith(t, s)
	for i := range 10000 {
		run(e, ev("192.0.2.1", time.Duration(i)*time.Millisecond, "/x", 200))
	}
	size := 0
	for _, l := range e.states[s.Name].m["192.0.2.1"].Value.(*group).seq {
		size += int(unsafe.Sizeof(l)) + cap(l.hits)*int(unsafe.Sizeof(seqHit{}))
		if l.ring != nil {
			size += int(unsafe.Sizeof(*l.ring))
		}
	}
	if size == 0 || size > 16<<10 { // docs/scenarios.md
		t.Fatalf("%d bytes for one group", size)
	}
}

// The longest sequence, with every event counting towards every step.
func BenchmarkLongestSequence(b *testing.B) {
	var y strings.Builder
	y.WriteString("name: t/long\nversion: 1\ntype: sequence\nwindow: 1h\ndecision: {action: log, duration: 1m, scope: ip}\nsteps:\n")
	for range MaxSteps - 1 {
		fmt.Fprintf(&y, "  - {filter: \"evt.Path != ''\", count: %d}\n", MaxHitsPerGroup/MaxSteps)
	}
	y.WriteString("  - {filter: \"evt.Path == '/never'\"}\n")
	list, errs := ParseFile("t.yaml", []byte(y.String()))
	if len(errs) > 0 {
		b.Fatal(errs)
	}
	e := NewEngine(EngineOptions{Budget: time.Second})
	e.SetScenarios(list)
	x := ev("192.0.2.1", 0, "/x", 200)
	b.ReportAllocs()
	for b.Loop() {
		x.Time = x.Time.Add(time.Millisecond)
		e.Process(x, 0)
	}
}
