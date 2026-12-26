package scenario

import (
	"math"
	"slices"
	"time"
)

// A group follows every step of a sequence at once. For each step it keeps
// when the run of steps up to and including it began, for the run that
// began last. That one is enough to find every sequence there is: the
// window leaves a later start more time, and max_gap only depends on the
// step's last event. An attacker cannot hide a sequence behind an earlier
// one that was begun and not finished.
type seqLevel struct {
	start int64 // when the latest completed run up to this step began, or never
	last  int64 // the step's last event
	// hits are events that count towards the step, oldest first, at most
	// Step.Count: the last Count-1, and the latest before them that the step
	// can begin with. The step can always begin with the first of them.
	hits []seqHit
	// Steps that are not exact count in buckets, or, when there is no window
	// at all, just count.
	ring *seqRing
	n    int
}

// seqHit is an event at a time, and when the run it continues began if the
// step begins with it (never if it cannot).
type seqHit struct{ at, start int64 }

const never int64 = math.MinInt64

// seqRing is a counterRing that also keeps, for each bucket, the latest
// start among its events.
type seqRing struct {
	width  int64
	slots  [ringBuckets]int64
	counts [ringBuckets]uint32
	starts [ringBuckets]int64
}

func (r *seqRing) add(t, start int64) {
	slot := t / r.width
	i := (slot%ringBuckets + ringBuckets) % ringBuckets
	if r.counts[i] > 0 && r.slots[i] > slot {
		return // older than the ring: outside the window
	}
	if r.counts[i] == 0 || r.slots[i] < slot {
		r.slots[i], r.counts[i], r.starts[i] = slot, 0, never
	}
	r.counts[i]++
	r.starts[i] = max(r.starts[i], start)
}

// begin returns the latest start from which there are count events. The
// events of a bucket count from every start in it.
func (r *seqRing) begin(latest int64, count int) int64 {
	cur, n, start := latest/r.width, 0, never
	for slot := cur; slot > cur-ringBuckets; slot-- {
		i := (slot%ringBuckets + ringBuckets) % ringBuckets
		if r.counts[i] == 0 || r.slots[i] != slot {
			continue
		}
		if n += int(r.counts[i]); n >= count {
			start = max(start, r.starts[i])
		}
	}
	return start
}

// markExact picks the steps whose events are kept one by one: those with the
// smallest counts, as long as they need at most MaxHitsPerGroup together.
func markExact(steps []Step) {
	order := make([]int, len(steps))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return steps[a].Count - steps[b].Count })
	room := MaxHitsPerGroup
	for _, i := range order {
		room -= steps[i].Count
		steps[i].exact = room >= 0
	}
}

// sequence adds an event to a group and reports whether it completes the
// sequence, and whether it is one of any step.
func (g *group) sequence(s *Scenario, in input, now time.Time) (complete, counted bool) {
	t := now.UnixNano()
	if g.seq == nil {
		g.seq = make([]seqLevel, len(s.steps))
		for i := range g.seq {
			g.seq[i].start = never
		}
		g.latest = t
	}
	// Events arrive out of order (a slow request completes late), so windows
	// end at the latest one, not at this one.
	g.latest = max(g.latest, t)
	window := int64(s.Window)
	// Last step first: a step begins after the one before has completed, not
	// with the event that completes it.
	for i := len(s.steps) - 1; i >= 0; i-- {
		step, l := &s.steps[i], &g.seq[i]
		start := t // if the step begins with this event
		if i > 0 {
			before := &g.seq[i-1]
			if before.start == never || window > 0 && g.latest-before.start > window {
				continue // later steps began no later
			}
			start = before.start
			if step.MaxGap > 0 && t-before.last > int64(step.MaxGap) {
				start = never
			}
		}
		within := int64(step.Window)
		if window > 0 && (within <= 0 || within > window) {
			within = window // the whole sequence has to fit
		}
		if ok, err := step.Filter.match(in); err != nil || !ok {
			continue
		}
		counted = true
		switch {
		case step.exact:
			start = l.add(step.Count, within, t, start, g.latest)
		case within > 0:
			if l.ring == nil {
				l.ring = &seqRing{width: max(within/ringBuckets, 1)}
			}
			if start != never || l.ring.begin(g.latest, 1) != never { // or it follows nothing that counts
				l.ring.add(t, start)
				start = l.ring.begin(g.latest, step.Count)
			}
		case l.n > 0 || start != never:
			// Without a window it does not matter when the run began, and
			// the first event it can begin with serves best.
			if l.n++; l.n < step.Count {
				start = never
			} else {
				start = t
			}
		}
		l.last = max(l.last, t)
		if start == never || window > 0 && g.latest-start > window {
			continue
		}
		if i == len(s.steps)-1 {
			g.seq = nil
			return true, true
		}
		l.start = max(l.start, start)
	}
	return false, counted
}

// add counts an event towards a step that needs count of them within a
// window (0 for none). When they are complete it returns when the run began.
func (l *seqLevel) add(count int, within, t, start, latest int64) int64 {
	if within > 0 {
		if latest-t > within {
			return never
		}
		l.hits = slices.DeleteFunc(l.hits, func(h seqHit) bool { return latest-h.at > within })
	}
	first := 0
	for first < len(l.hits) && l.hits[first].start == never {
		first++
	}
	l.hits = slices.Delete(l.hits, 0, first)
	if len(l.hits) == 0 && start == never {
		return never
	}
	began := never
	for i := 0; i <= len(l.hits)+1-count && i < len(l.hits); i++ {
		began = max(began, l.hits[i].start)
	}
	if count == 1 {
		began = max(began, start)
	}
	if len(l.hits) == count { // make room
		drop := 0
		if count > 1 && l.hits[1].start == never || count == 1 && start == never {
			drop = 1
		}
		if drop == len(l.hits) {
			return began // the one event kept is the better one
		}
		l.hits = slices.Delete(l.hits, drop, drop+1)
	}
	if len(l.hits) == cap(l.hits) {
		l.hits = append(make([]seqHit, 0, min(max(2*cap(l.hits), 2), count)), l.hits...)
	}
	l.hits = append(l.hits, seqHit{t, start})
	return began
}
