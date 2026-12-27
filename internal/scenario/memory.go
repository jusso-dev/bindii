package scenario

import (
	"container/list"
	"reflect"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// The numbers of groups are bounded, but somebody who stays just below the
// thresholds with ten thousand addresses, which anybody with IPv6 has, makes each
// of them as large as it can be. So what they take up together is bounded, too.
// Whoever has not been seen for longest is forgotten first, where most is taken up.

func sizeOf[T any]() int { return int(reflect.TypeFor[T]().Size()) } // #nosec G115 -- small

var (
	hitSize      = sizeOf[hit]()
	sourceSize   = sizeOf[source]()
	ringSize     = sizeOf[counterRing]()
	groupSize    = sizeOf[group]()
	levelSize    = sizeOf[seqLevel]()
	seqHitSize   = sizeOf[seqHit]()
	seqRingSize  = sizeOf[seqRing]()
	entrySize    = sizeOf[sigEntry]()
	endpointSize = sizeOf[endpointSig]()
	folderSize   = sizeOf[folderSig]()
	retriesSize  = sizeOf[scoring.Retries]()
)

// slotSize is about what an entry of a map and of a list take up.
const slotSize = 160

// takes is about what a group takes up, in bytes.
func (g *group) takes() int {
	n := groupSize + slotSize + 2*len(g.key) + (cap(g.hits)+cap(g.spread))*hitSize + cap(g.from)*sourceSize + cap(g.seq)*levelSize
	if g.ring != nil {
		n += ringSize
	}
	for i := range g.seq {
		n += cap(g.seq[i].hits) * seqHitSize
		if g.seq[i].ring != nil {
			n += seqRingSize
		}
	}
	return n
}

// takes is about what an entry takes up, in bytes.
func (e *sigEntry) takes() int {
	n := entrySize + slotSize + 2*len(e.key) + cap(e.last)*endpointSize + cap(e.folders)*folderSize
	if e.retries != nil {
		n += retriesSize
	}
	return n
}

// measure updates what the group that the last event went to takes up.
func (st *scenState) measure() {
	if g := st.touched; g != nil {
		n := g.takes()
		st.used += n - g.size
		g.size, st.touched = n, nil
	}
}

func (st *scenState) drop(el *list.Element) {
	g := el.Value.(*group)
	st.used -= g.size
	delete(st.m, g.key)
	st.lru.Remove(el)
}

func (s *sigStore) drop(el *list.Element) {
	x := el.Value.(*sigEntry)
	s.used -= x.size
	delete(s.m, x.key)
	s.lru.Remove(el)
}

// fit forgets groups until all take up no more than MaxMemory. The one that the last
// event went to stays.
func (e *Engine) fit() {
	if e.opts.MaxMemory <= 0 {
		return
	}
	total := e.sigs.used
	for _, st := range e.states {
		total += st.used
	}
	for total > e.opts.MaxMemory {
		var most *scenState
		used := 0
		for _, st := range e.states {
			if st.used > used && st.lru.Len() > 1 {
				most, used = st, st.used
			}
		}
		switch {
		case e.sigs.used >= used && e.sigs.lru.Len() > len(groupKinds):
			before := e.sigs.used
			e.sigs.drop(e.sigs.lru.Back())
			total -= before - e.sigs.used
		case most != nil:
			most.drop(most.lru.Back())
			total -= used - most.used
		default:
			return
		}
		e.evicted.Add(1)
	}
}
