package scenario

import (
	"container/list"
	"context"
	"fmt"
	"hash/maphash"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// Match is a scenario firing for a group key.
type Match struct {
	Scenario string
	Key      scoring.Key // decision scope and value
	Group    string      // groupby value that fired
	Action   string      // log | challenge | tarpit | block
	Duration time.Duration
	Labels   map[string]string
	Time     time.Time
	Origin   string
	Source   string // file the scenario was loaded from
	// Client fingerprint of the event that completed the match (for
	// alert summaries and SIEM records).
	ClientIP string
	ASN      uint32
	JA4      string
	Path     string // normalised path of that event
	// Others, if set, is the action for the addresses that have the
	// correlation key Key but took no part, or next to none ("none" for no
	// action). From are those that did, which the action is for, and Took
	// all that had any part in it.
	Others     string
	From, Took []netip.Addr
	// Part, if set, says that a decision by address is only for some of its
	// requests: see identity.Client.Part.
	Part string
}

// EngineOptions configure an Engine.
type EngineOptions struct {
	// Budget bounds evaluation time per event across all scenarios.
	Budget time.Duration
	// MaxKeysPerScenario bounds per-scenario group state (LRU).
	MaxKeysPerScenario int
	// MaxMemory bounds what all groups take up together, in bytes; 0 for no bound.
	MaxMemory int
	// PanicLimit disables a scenario after this many recovered panics.
	PanicLimit int
	Log        *slog.Logger
}

// Stats are engine counters.
type Stats struct {
	Events            uint64
	Matches           uint64
	BudgetExceeded    uint64
	Evicted           uint64 // groups forgotten for MaxMemory
	Panics            uint64
	MatchesByScenario map[string]uint64
	Disabled          []string
}

// Engine evaluates scenarios against the event stream.
type Engine struct {
	opts                                    EngineOptions
	log                                     *slog.Logger
	set                                     atomic.Pointer[scenarioSet]
	events, matches, budgetExceeded, panics atomic.Uint64
	evicted                                 atomic.Uint64
	now                                     func() time.Time

	mu     sync.Mutex // guards state maps and per-scenario counters
	states map[string]*scenState
	sigs   *sigStore // previous payload signature per group, shared by scenarios
}

type scenarioSet struct {
	list []*Scenario
}

// NewEngine returns an engine with no scenarios.
func NewEngine(o EngineOptions) *Engine {
	if o.Budget <= 0 {
		o.Budget = 200 * time.Microsecond
	}
	if o.MaxKeysPerScenario <= 0 || o.MaxKeysPerScenario > MaxKeysPerScen {
		o.MaxKeysPerScenario = 10000
	}
	if o.PanicLimit <= 0 {
		o.PanicLimit = 3
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	e := &Engine{opts: o, log: o.Log.With("component", "scenario"), now: time.Now, states: map[string]*scenState{}, sigs: newSigStore(o.MaxKeysPerScenario * 4)}
	e.set.Store(&scenarioSet{})
	return e
}

// SetScenarios replaces the active scenarios. State is kept only for a
// scenario whose compiled definition is byte-for-byte unchanged (same
// definition hash); any edit starts it fresh, so new logic never runs on
// old buckets or sequence cursors, and a fixed scenario is re-enabled.
func (e *Engine) SetScenarios(list []*Scenario) {
	cp := append([]*Scenario(nil), list...)
	sort.SliceStable(cp, func(i, j int) bool { return cp[i].Name < cp[j].Name })
	e.mu.Lock()
	next := map[string]*scenState{}
	for _, s := range cp {
		h := s.hash()
		if st, ok := e.states[s.Name]; ok && st.defHash == h {
			next[s.Name] = st
			continue
		}
		next[s.Name] = newScenState(s, e.opts.MaxKeysPerScenario)
	}
	e.states = next
	e.set.Store(&scenarioSet{list: cp}) // under the lock: a scenario never runs on another definition's state
	e.mu.Unlock()
}

// Scenarios returns the active scenarios.
func (e *Engine) Scenarios() []*Scenario { return e.set.Load().list }

// Stats returns counters.
func (e *Engine) Stats() Stats {
	st := Stats{Events: e.events.Load(), Matches: e.matches.Load(), BudgetExceeded: e.budgetExceeded.Load(), Panics: e.panics.Load(), Evicted: e.evicted.Load(), MatchesByScenario: map[string]uint64{}}
	e.mu.Lock()
	for name, s := range e.states {
		st.MatchesByScenario[name] = s.matches
		if s.disabled {
			st.Disabled = append(st.Disabled, name)
		}
	}
	e.mu.Unlock()
	sort.Strings(st.Disabled)
	return st
}

// Process evaluates every enabled scenario against one event and returns
// matches. It never panics: a scenario that panics is skipped for this
// event and disabled after PanicLimit panics. When the per-event budget is
// exceeded the remaining scenarios are skipped and counted; the starting
// scenario rotates per event so skipping is spread fairly.
func (e *Engine) Process(ev *scoring.Event, score float64) []Match {
	n := e.events.Add(1)
	if len(e.set.Load().list) == 0 {
		return nil
	}
	deadline := time.Now().Add(e.opts.Budget)
	base := FromEvent(ev, score)
	var out []Match
	e.mu.Lock()
	defer e.mu.Unlock()
	set := e.set.Load()
	past := e.sigs.history(ev, &base)
	base.ServedBefore = past["evt.Client.IP"].served || ev.Had
	base.Outage = base.maybeBroken() && e.sigs.outage(ev)
	// Scenarios differ only in what depends on the groupby field (PayloadChanged,
	// PayloadSimilar, OftenRejected and the like), so few inputs are built per event, not one each.
	var inputs [256]input
	k := len(set.list)
	off := int(n % uint64(max(k, 1)))
	for i := 0; i < k; i++ {
		s := set.list[(off+i)%k]
		if s.Disabled {
			continue
		}
		st := e.states[s.Name]
		if st == nil || st.disabled {
			continue
		}
		if i > 0 && !time.Now().Before(deadline) {
			e.budgetExceeded.Add(1)
			break
		}
		h := past[groupKind(s.GroupBy)]
		in := &inputs[h.index()]
		if in.evt == nil {
			evt := base
			evt.PayloadChanged, evt.PayloadSimilar, evt.OftenRejected, evt.OftenAccepted = h.changed, h.similar, h.rejected, h.accepted
			evt.Rejected, evt.Sprayed, evt.OftenCreates = evt.Rejected || h.guess, h.sprayed, h.creates
			if evt.PasswordRetried = h.retried; h.retried {
				evt.Guess = int(ev.Tried()) // #nosec G115 -- a hash
			}
			*in = newInput(&evt)
		}
		m, ok := e.evalSafe(s, st, ev, *in)
		st.measure()
		if ok {
			st.matches++
			e.matches.Add(1)
			out = append(out, m)
		}
	}
	e.fit()
	return out
}

func (e *Engine) evalSafe(s *Scenario, st *scenState, ev *scoring.Event, in input) (m Match, ok bool) {
	defer func() {
		if p := recover(); p != nil {
			e.panics.Add(1)
			st.panics++
			if st.panics >= e.opts.PanicLimit {
				st.disabled = true
				e.log.Error("scenario disabled after repeated panics", "scenario", s.Name, "panics", st.panics)
			} else {
				e.log.Error("scenario panicked", "scenario", s.Name, "panic", fmt.Sprint(p))
			}
			ok = false
		}
	}()
	return st.process(s, ev, in)
}

// scenState is per-scenario group state, bounded by an LRU of groups and,
// within each group, by the scenario's own threshold.
type scenState struct {
	defHash  uint64
	matches  uint64
	panics   int
	disabled bool
	max      int
	m        map[string]*list.Element
	lru      *list.List
	seed     maphash.Seed
	used     int    // about what the groups take up, in bytes
	touched  *group // by the last event
}

// hit is one counted event: when it happened and, for distinct counting,
// a hash of the distinct value and its weight.
type hit struct {
	at     time.Time
	h      uint64
	host   uint64 // a hash of the host asked, for Def.ClearedBy
	first  int64  // when the value first came, for Def.Burst
	weight int
	// similar tells that it weighs little for being like the one before it, and
	// not for coming together with others. See group.reweigh.
	similar bool
	// payload is that of the request, if the value is one.
	payload scoring.PayloadID
}

// Weights of a distinct value: of one, and of one that came with others (see
// Def.Burst). What a page sends at once cannot be a reaction to the answers,
// but a client could send what it tries out in batches, so it does count.
const (
	weightFull  = 10
	weightBurst = 1
	maxBurst    = 5 * time.Second
)

type group struct {
	key         string
	size        int     // what it took up when it was last measured
	level       float64 // leaky bucket level
	lastLeak    time.Time
	hits        []hit         // distinct values (counter or leaky); at most MaxHitsPerGroup
	spread      []hit         // where new distinct values came from; at most min_spread
	ring        *counterRing  // counters without distinct: fixed-size time buckets
	seq         []seqLevel    // a sequence's steps
	latest      int64         // the latest event of a sequence, in nanoseconds
	from        []source      // see Match.From; at most maxSources, latest last
	addr        netip.Addr    // where what counted last came from, if the group is a host
	addrAt      time.Time     // when that was
	moved       time.Time     // when that was last another one than before
	held        netip.Prefix  // what the last decision on the host was for
	counted     time.Time     // when the last value with its full weight came
	countedTook time.Duration // until that was answered
	lastFire    time.Time
	outage      time.Time // when the last event came that an outage may have to answer for
	caught      time.Time // when the threshold was last passed
	lastSeen    time.Time
}

// source is a host that took part in what a scenario counts.
type source struct {
	net       netip.Prefix // its addresses: an IPv6 host may use another each time
	addr      netip.Addr   // the latest of them
	n         int          // the weight of the events that counted, within the horizon of one another
	burst     int          // of n, what came together with the last that had its full weight
	excess    int          // of n, what came together beyond the weight of one event
	doubt     int          // of n, errors that may be the fault of the application (see Evt.maybeBroken)
	both      int          // of n, what is in excess and in doubt
	crowd     int          // of n, what is no more than the mistakes of visitors with the same browser (see Evt.crowd), but for excess
	level     int          // what a leaky bucket for this host alone would hold
	at, fired int64        // when the last of them was, and when it was last in a match
}

// minPart is how many of the counted events a host needs for the action,
// or as many as the scenario does if that is fewer. A visitor who mistypes a
// password while someone with the same browser guesses them has one.
const minPart = 3

func (s *Scenario) minPart() int { return min(s.needs(), minPart) }

// needs is how many events the scenario takes to match.
func (s *Scenario) needs() int {
	n := 1
	switch s.Type {
	case TypeLeaky:
		n = s.Capacity + 1
	case TypeCounter:
		n = s.Threshold
	case TypeSequence:
		n = 0
		for _, st := range s.steps {
			n += st.Count
		}
	}
	return n
}

// part reports whether the host has more than next to no part in what is
// counted. All that comes at once adds no more than one event does, or a
// visitor would have a part in what others do by loading a page whose session
// has expired. In an outage, errors of an application that has served the host
// before add nothing. Nor do the mistakes of visitors who sign in with the same
// browser. Whoever passes the threshold alone has a part in any case.
func (x source) part(s *Scenario, outage bool) bool {
	n := x.n
	if s.spread != nil {
		n -= x.crowd // it takes many addresses, so what one does in a crowd is none of it
	}
	alone := n >= s.needs()*weightFull
	if s.Type == TypeLeaky {
		alone = x.level > s.Capacity*weightFull
	}
	own := x.n - x.excess - x.crowd
	if outage {
		own -= x.doubt - x.both
	}
	return own >= s.minPart()*weightFull && !x.passerBy() || alone
}

// maxSources bounds the hosts remembered for a group. It is more than a
// fingerprint may have without being common, by default.
const maxSources = 64

// horizon is how long an event counts.
func (s *Scenario) horizon() time.Duration {
	if s.Type == TypeLeaky {
		return time.Duration(s.Capacity) * time.Duration(s.Leak)
	}
	return time.Duration(s.Window)
}

// memory is how long it matters that a host has used another address: while what
// came from there counts, and once it was held, while it may still be.
func (g *group) memory(s *Scenario) time.Duration {
	if g.lastFire.IsZero() {
		return s.horizon()
	}
	return max(s.horizon(), time.Duration(s.Decision.Duration), time.Duration(s.ReentryGuard))
}

// took records that an event from an address counted.
func (g *group) took(s *Scenario, e *Evt, a netip.Addr, now time.Time, weight int) {
	if !a.IsValid() {
		return
	}
	if g.addr.IsValid() && g.addr != a && now.Sub(g.addrAt) <= g.memory(s) {
		g.moved = now
	}
	g.addr, g.addrAt = a, now
	if s.Others() == "" {
		return
	}
	x := source{net: identity.HostNet(a), addr: a.Unmap(), n: weight, level: weight, at: now.UnixNano()}
	if weight < weightFull {
		x.burst = weight
	}
	if i := g.source(x.net); i >= 0 {
		if y := g.from[i]; x.at-y.at <= int64(s.horizon()) {
			x.n += y.n
			x.excess, x.doubt, x.both, x.crowd = y.excess, y.doubt, y.both, y.crowd
			if s.Leak > 0 {
				x.level += max(0, y.level-int(max(0, x.at-y.at)*weightFull/int64(s.Leak)))
			}
			if x.burst > 0 {
				if x.burst += y.burst; x.burst > weightFull {
					x.excess += weight
					if e.maybeBroken() {
						x.both += weight
					}
				}
			}
			x.at = max(x.at, y.at)
		}
		x.fired = g.from[i].fired
		g.from = slices.Delete(g.from, i, i+1)
	} else if len(g.from) >= maxSources {
		g.from = slices.Delete(g.from, 0, 1)
	}
	if e.maybeBroken() {
		x.doubt += weight
	}
	// Others with the same browser fill the bucket as well, and some of them are
	// refused a few times in a row, too. So it takes a little more.
	if e.alone && s.spread == nil && !e.crowd && x.burst <= weightFull {
		x.crowd += weight / 3
	}
	if e.crowd && x.burst <= weightFull {
		x.crowd += weight
	}
	if e.Outage {
		g.outage = now
	}
	g.from = append(g.from, x)
}

// inOutage reports whether there has been an outage where the group sent its
// requests, while they counted. The first errors come before that is known.
func (g *group) inOutage(s *Scenario, now time.Time) bool {
	return !g.outage.IsZero() && now.Sub(g.outage) <= s.horizon()
}

// blameless reports whether all that counted may be the fault of the application,
// or whether it is that of visitors who have the same browser by chance: without
// what happens to them, little is left.
func (g *group) blameless(s *Scenario, now time.Time) bool {
	since, outage := now.Add(-s.horizon()).UnixNano(), g.inOutage(s, now)
	hosts, doubtful, crowd, rest := 0, 0, 0, 0
	for _, x := range g.from {
		if x.at < since {
			continue
		}
		hosts++
		if outage && x.doubt >= x.n {
			doubtful++
		}
		crowd += x.crowd
		rest += x.n - x.excess - x.crowd
	}
	return hosts > 0 && doubtful == hosts || crowd > 0 && rest < max(crowd, s.needs()*weightFull)
}

// passerBy reports whether most of what the host has added is no more than the
// mistakes of a visitor.
func (x source) passerBy() bool { return x.crowd > 0 && 2*x.crowd >= x.n-x.excess }

// weightWithin adds a weight, which a repetition has none of, because it is no
// reaction to anything, and
// returns the largest weight of a window that holds it. There can be more
// values than are remembered, so their weight is kept by time.
func (g *group) weightWithin(s *Scenario, at time.Time, weight int) int {
	if g.ring == nil {
		g.ring = newCounterRing(time.Duration(s.Window))
	}
	if weight > 0 {
		g.ring.add(at, weight)
	}
	return g.ring.most(at)
}

// weigh returns the weight of a distinct value, and whether it is less than that
// of others for being similar to one of them.
func (g *group) weigh(s *Scenario, ev *scoring.Event, e *Evt) (weight int, similar bool) {
	if s.Burst > 0 && !g.counted.IsZero() && ev.Together(g.counted, g.countedTook, time.Duration(s.Burst)) {
		return weightBurst, false
	}
	if s.Burst > 0 && (e.PayloadSimilar || s.Distinct == payloadField && g.hasAlmost(ev.PayloadID())) {
		return weightBurst, true
	}
	g.counted, g.countedTook = ev.Time, ev.Took
	return weightFull, false
}

// reweigh returns what is added for a value that is there already. One that came
// after a similar one weighed little. If it comes again after another, that was
// chance: somebody goes through a list in another order.
func (g *group) reweigh(s *Scenario, ev *scoring.Event, e *Evt, x *hit) int {
	if !x.similar {
		return 0
	}
	weight, similar := g.weigh(s, ev, e)
	added := weight - x.weight
	x.weight, x.similar = weight, similar
	return added
}

// hasAlmost reports whether a payload has the words of one that counted, and only
// numbers differ. The queries of a page take turns,
// so the last payload is not enough to compare with. But among many short ones
// there is nearly always one that is similar by chance.
func (g *group) hasAlmost(id scoring.PayloadID) bool {
	return slices.ContainsFunc(g.hits, func(h hit) bool { return h.weight == weightFull && h.payload.OnlyNumbers(id) })
}

func (g *group) source(host netip.Prefix) int {
	return slices.IndexFunc(g.from, func(x source) bool { return x.net == host })
}

// goesOn reports whether a host with a part in this event is to be held although
// the threshold has not been passed again. The others whose events made it
// pass may be held already, and then too few are left for that. So whoever
// goes on soon after is held as soon as its own part is large enough.
func (g *group) goesOn(s *Scenario, a netip.Addr, now time.Time) bool {
	if s.Others() == "" || !a.IsValid() || g.caught.IsZero() || now.Sub(g.caught) > s.horizon() {
		return false
	}
	i := g.source(identity.HostNet(a))
	return i >= 0 && g.from[i].at == now.UnixNano() && g.from[i].part(s, g.inOutage(s, now)) &&
		g.from[i].fired <= now.Add(-time.Duration(s.ReentryGuard)).UnixNano()
}

// sources returns the addresses that had any part within the horizon, those
// among them that had more than next to none, and whether one of the latter
// has not been in a match within the guard.
func (g *group) sources(s *Scenario, now time.Time) (took, from []netip.Addr, unguarded bool) {
	since, guard := now.Add(-s.horizon()).UnixNano(), now.Add(-time.Duration(s.ReentryGuard)).UnixNano()
	outage := g.inOutage(s, now)
	for _, x := range g.from {
		if x.at < since && s.Type != TypeTrigger {
			continue
		}
		part := x.part(s, outage)
		if part || !x.passerBy() {
			took = append(took, x.addr)
		}
		if part {
			from = append(from, x.addr)
			unguarded = unguarded || x.fired <= guard
		}
	}
	return took, from, unguarded
}

func newScenState(s *Scenario, max int) *scenState {
	return &scenState{defHash: s.hash(), max: max, m: map[string]*list.Element{}, lru: list.New(), seed: maphash.MakeSeed()}
}

func (st *scenState) get(key string, now time.Time) *group {
	if el, ok := st.m[key]; ok {
		st.lru.MoveToFront(el)
		st.touched = el.Value.(*group)
		return st.touched
	}
	for st.lru.Len() >= st.max {
		st.drop(st.lru.Back())
	}
	g := &group{key: key, lastLeak: now}
	st.m[key], st.touched = st.lru.PushFront(g), g
	return g
}

// hitCap bounds the distinct hashes kept per group: enough to reach the
// distinct threshold or minimum and never more than MaxHitsPerGroup, which
// bounds the scan for each event. EngineOptions.MaxMemory bounds what all
// groups take up.
func hitCap(s *Scenario) int {
	n := s.MinDistinct
	if s.Type == TypeCounter && s.Threshold > n {
		n = s.Threshold
	}
	if s.Type == TypeLeaky && s.Capacity+1 > n {
		n = s.Capacity + 1
	}
	if s.spread != nil || s.Burst > 0 {
		n = max(4*n, 128) // a value that is forgotten would be new again
	}
	return min(max(n, 1), MaxHitsPerGroup)
}

// ringBuckets is the number of sub-windows a counter window is split into.
const ringBuckets = 32

// counterRing counts events over a sliding window in fixed time buckets:
// constant memory and constant work per event whatever the threshold.
// The window is approximated to within one bucket (1/32 of the window).
type counterRing struct {
	width  int64 // bucket width in nanoseconds
	slots  [ringBuckets]int64
	counts [ringBuckets]uint32
}

func newCounterRing(window time.Duration) *counterRing {
	w := int64(window) / ringBuckets
	if w < 1 {
		w = 1
	}
	return &counterRing{width: w}
}

// remove takes back what add added.
func (r *counterRing) remove(t time.Time, n int) {
	slot := t.UnixNano() / r.width
	if i := (slot%ringBuckets + ringBuckets) % ringBuckets; r.slots[i] == slot {
		r.counts[i] -= min(r.counts[i], uint32(n)) // #nosec G115 -- a weight
	}
}

func (r *counterRing) add(t time.Time, n int) {
	slot := t.UnixNano() / r.width
	i := int(slot % ringBuckets)
	if i < 0 {
		i += ringBuckets
	}
	if r.slots[i] != slot {
		if r.slots[i] > slot {
			return // older than the ring: outside the window
		}
		r.slots[i], r.counts[i] = slot, 0
	}
	r.counts[i] += uint32(n) // #nosec G115 -- a weight, or 1
}

// most returns the largest count of a window that holds t. For the latest
// event that is the window it ends; later events may follow a late one.
func (r *counterRing) most(t time.Time) int {
	slot := t.UnixNano() / r.width
	latest := slot
	for i := range r.slots {
		if r.counts[i] > 0 {
			latest = max(latest, r.slots[i])
		}
	}
	best := 0
	for end := slot; end <= min(latest, slot+ringBuckets-1); end++ {
		n := 0
		for i := range r.slots {
			if r.slots[i] > end-ringBuckets && r.slots[i] <= end {
				n += int(r.counts[i])
			}
		}
		best = max(best, n)
	}
	return best
}

func (r *counterRing) reset() { *r = counterRing{width: r.width} }

func (st *scenState) process(s *Scenario, ev *scoring.Event, in input) (Match, bool) {
	now := ev.Time
	groupVal := s.groupBy(in.evt)
	if groupVal == "" {
		return Match{}, false
	}
	if s.perHost() && !ev.Client.Embedded {
		if p := part(s, ev); p != "" {
			groupVal += "|" + p // reentry_guard is not to cover up what the client does itself
		}
	}
	fired := false
	switch s.Type {
	case TypeSequence:
		// Sequences need state for partial progress, but only groups that
		// match some step are created.
		g, ok := st.m[groupVal]
		var gr *group
		if ok {
			st.lru.MoveToFront(g)
			gr = g.Value.(*group)
			st.touched = gr
		} else {
			if !anyStep(s, in) {
				return Match{}, false
			}
			gr = st.get(groupVal, now)
		}
		gr.lastSeen = now
		complete, counted := gr.sequence(s, in, now)
		if counted {
			gr.took(s, in.evt, ev.Client.IP, now, weightFull)
		}
		if complete {
			return st.fire(s, gr, ev, groupVal, now)
		}
		return Match{}, false
	}

	if s.cleared != nil && ev.Status != 0 && !ev.ByBindii {
		// A value that comes to match does not count any longer. It takes an
		// answer of the application, not a request that the client gave up,
		// and one for the same host: another may answer everything.
		if el, ok := st.m[groupVal]; ok {
			if hits := &el.Value.(*group).hits; len(*hits) > 0 {
				if ok, err := s.cleared.match(in); err == nil && ok {
					if i := indexHash(*hits, maphash.String(st.seed, s.distinct(in.evt))); i >= 0 && (*hits)[i].host == maphash.String(st.seed, ev.Host) {
						if ring := el.Value.(*group).ring; ring != nil {
							ring.remove(time.Unix(0, (*hits)[i].first), (*hits)[i].weight)
						}
						*hits = slices.Delete(*hits, i, i+1)
					}
				}
			}
		}
	}

	// Trigger, leaky and counter: the filter runs before any state is
	// touched, so non-matching traffic never creates or evicts groups.
	ok, err := s.filter.match(in)
	if err != nil || !ok {
		return Match{}, false
	}
	g := st.get(groupVal, now)
	g.lastSeen = now
	if s.Type == TypeTrigger {
		g.took(s, in.evt, ev.Client.IP, now, weightFull)
		return st.fire(s, g, ev, groupVal, now)
	}
	var dh uint64
	if s.distinct != nil {
		dh = maphash.String(st.seed, s.distinct(in.evt))
	}
	limit := hitCap(s)
	switch s.Type {
	case TypeLeaky:
		leak := time.Duration(s.Leak)
		// The bucket drains on the latest time seen. A late event (an
		// overlapping request completing out of order) adds its token
		// without rewinding or freezing the drain clock.
		if el := now.Sub(g.lastLeak); el > 0 {
			g.level -= float64(el) / float64(leak)
			if g.level < 0 {
				g.level = 0
			}
			g.lastLeak = now
		}
		weight := weightFull
		if s.distinct != nil {
			// Distinct values expire a full drain of the bucket after they were
			// last seen. Until then, a repeat does not add to it.
			g.hits = expire(g.hits, now.Add(-time.Duration(s.Capacity)*leak))
			if i := indexHash(g.hits, dh); i >= 0 {
				if now.After(g.hits[i].at) {
					g.hits[i].at = now
				}
				if weight = g.reweigh(s, ev, in.evt, &g.hits[i]); weight <= 0 {
					return Match{}, false
				}
			} else {
				x := hit{at: now, h: dh, payload: ev.PayloadID()}
				x.weight, x.similar = g.weigh(s, ev, in.evt)
				weight = x.weight
				g.hits = appendCapped(g.hits, x, limit)
			}
		}
		g.took(s, in.evt, ev.Client.IP, now, weight)
		g.level += float64(weight) / weightFull
		if g.level > float64(s.Capacity) && (s.MinDistinct == 0 || len(g.hits) >= s.MinDistinct) {
			fired = true
			g.level = 0
			g.hits = g.hits[:0]
		}
	case TypeCounter:
		count := 0
		if s.distinct != nil {
			g.hits = expire(g.hits, now.Add(-time.Duration(s.Window)))
			x := hit{at: now, h: dh, first: now.UnixNano(), weight: weightFull, payload: ev.PayloadID()}
			if s.cleared != nil {
				x.host = maphash.String(st.seed, ev.Host)
			}
			i, added := indexHash(g.hits, dh), 0
			fresh := i < 0
			if fresh {
				x.weight, x.similar = g.weigh(s, ev, in.evt)
				added = x.weight
			} else {
				added = g.reweigh(s, ev, in.evt, &g.hits[i])
			}
			if added > 0 {
				g.took(s, in.evt, ev.Client.IP, now, added)
			}
			if s.Burst > 0 {
				count = g.weightWithin(s, now, added) / weightFull
			} else {
				count = mostWithin(g.hits, x, time.Duration(s.Window))
			}
			if s.spread != nil && fresh {
				g.spread = appendDistinct(g.spread, hit{at: now, h: maphash.String(st.seed, s.spread(in.evt))}, s.MinSpread)
			}
			g.hits = appendDistinct(g.hits, x, limit)
			if s.spread != nil {
				g.spread = expire(g.spread, now.Add(-time.Duration(s.Window)))
				if len(g.spread) < s.MinSpread {
					count = 0
				}
			}
		} else {
			if g.ring == nil {
				g.ring = newCounterRing(time.Duration(s.Window))
			}
			g.took(s, in.evt, ev.Client.IP, now, weightFull)
			g.ring.add(now, 1)
			count = g.ring.most(now)
		}
		if count >= s.Threshold && (s.MinDistinct == 0 || count >= s.MinDistinct) {
			fired = true
			g.hits, g.spread = g.hits[:0], g.spread[:0]
			if g.ring != nil {
				g.ring.reset()
			}
		}
	}
	if fired {
		g.caught = now
	} else if !g.goesOn(s, ev.Client.IP, now) {
		return Match{}, false
	}
	return st.fire(s, g, ev, groupVal, now)
}

func anyStep(s *Scenario, in input) bool {
	ok, err := s.steps[0].Filter.match(in)
	return err == nil && ok
}

// expire removes hits older than cutoff. Events can arrive slightly out of
// order, so the whole slice is scanned rather than a sorted prefix.
func expire(hs []hit, cutoff time.Time) []hit {
	out := hs[:0]
	for _, h := range hs {
		if !h.at.Before(cutoff) {
			out = append(out, h)
		}
	}
	if cap(out) >= 32 && len(out) < cap(out)/4 {
		return slices.Clone(out) // what is over gives back its space
	}
	return out
}

// mostWithin returns the largest number of distinct values that one window
// holds together with x.
func mostWithin(hs []hit, x hit, window time.Duration) int {
	n, ordered := 1, true
	for _, h := range hs {
		if h.h != x.h {
			n++
			ordered = ordered && !h.at.After(x.at)
		}
	}
	if ordered {
		return n // the window ends with x, and expire has dropped what is older
	}
	var buf [MaxHitsPerGroup + 1]int64
	at := append(buf[:0], 0) // when the others were, seen from x
	for _, h := range hs {
		if h.h != x.h {
			at = append(at, int64(h.at.Sub(x.at)))
		}
	}
	slices.Sort(at)
	best, end := 0, 0
	for i, from := range at {
		if from > 0 {
			break
		}
		for end < len(at) && at[end]-from <= int64(window) {
			end++
		}
		best = max(best, end-i)
	}
	return best
}

// appendCapped appends, dropping the oldest entry when the cap is reached.
func appendCapped(hs []hit, h hit, limit int) []hit {
	if len(hs) >= limit {
		oldest := 0
		for i := range hs {
			if hs[i].at.Before(hs[oldest].at) {
				oldest = i
			}
		}
		hs[oldest] = h
		return hs
	}
	return append(hs, h)
}

// appendDistinct is appendCapped, but only moves a value that is already
// there to its latest time.
func appendDistinct(hs []hit, h hit, limit int) []hit {
	if i := indexHash(hs, h.h); i >= 0 {
		if h.at.After(hs[i].at) {
			hs[i].at = h.at
		}
		return hs
	}
	return appendCapped(hs, h, limit)
}

func indexHash(hs []hit, h uint64) int {
	for i := range hs {
		if hs[i].h == h {
			return i
		}
	}
	return -1
}

func (st *scenState) fire(s *Scenario, g *group, ev *scoring.Event, groupVal string, now time.Time) (Match, bool) {
	var took, from []netip.Addr
	fresh := false // an address took part that the last decision was not for
	if s.Others() != "" {
		if took, from, fresh = g.sources(s, now); len(from) == 0 && g.blameless(s, now) {
			return Match{}, false
		}
	}
	at := g.host(s, ev.Client.IP, now)
	if s.perHost() {
		fresh = g.held.IsValid() && (g.held.Bits() > at.Bits() || !g.held.Contains(at.Addr()))
	}
	if guard := time.Duration(s.ReentryGuard); guard > 0 && !g.lastFire.IsZero() && now.Sub(g.lastFire) < guard && !fresh {
		return Match{}, false
	}
	m := st.match(s, ev, groupVal, now)
	if s.perHost() {
		if g.held = at; !at.IsSingleIP() {
			m.Key = scoring.Key{Kind: scoring.KeyPrefix, Val: at.String()}
		}
	}
	if m.Key.Val == "" {
		return Match{}, false // no value for the decision scope (for example no session)
	}
	m.Others, m.From, m.Took = s.Others(), from, took
	for i := range g.from {
		if slices.Contains(from, g.from[i].addr) {
			g.from[i].fired = now.UnixNano()
		}
	}
	g.lastFire = now
	return m, true
}

// host returns the addresses that a decision on a host has to be for. An IPv6
// host has a /64. If it has used one address only, that is enough, because in
// some networks others have the rest.
func (g *group) host(s *Scenario, a netip.Addr, now time.Time) netip.Prefix {
	a = a.Unmap()
	if !g.moved.IsZero() && now.Sub(g.moved) <= g.memory(s) {
		return identity.HostNet(a)
	}
	return netip.PrefixFrom(a, a.BitLen())
}

// part returns which part of a host's requests a match is for. What pages of other
// sites make a browser send counts apart if the scenario counts by address or
// fingerprint. A picture on a page of this one is a request like others, except
// where a single one is enough for a decision.
func part(s *Scenario, ev *scoring.Event) string {
	apart := s.GroupBy == "" || s.GroupBy == "evt.Client.IP" || s.GroupBy == "evt.Client.CorrelationKey"
	if s.Type == TypeTrigger || ev.Client.Embedded && apart {
		return ev.Client.Part()
	}
	return ""
}

func (st *scenState) match(s *Scenario, ev *scoring.Event, groupVal string, now time.Time) Match {
	var val string
	c := ev.Client
	switch s.scope {
	case scoring.KeyIP:
		if c.IP.IsValid() {
			val = c.IP.Unmap().String()
		}
	case scoring.KeyCorrelation:
		val = c.CorrelationKey
	case scoring.KeySession:
		val = ev.SessionKey
	case scoring.KeyPrefix:
		if c.Prefix.IsValid() {
			val = c.Prefix.String()
		}
	}
	labels := make(map[string]string, len(s.Labels))
	for k, v := range s.Labels {
		labels[k] = v
	}
	m := Match{Scenario: s.Name, Key: scoring.Key{Kind: s.scope, Val: val}, Group: groupVal, Action: s.action,
		Duration: time.Duration(s.Decision.Duration), Labels: labels, Time: now, Origin: s.Origin, Source: s.Source,
		ASN: ev.Client.ASN, JA4: ev.Client.JA4, Path: ev.Path, Part: part(s, ev)}
	if ev.Client.IP.IsValid() {
		m.ClientIP = ev.Client.IP.String()
	}
	return m
}

// Sweep drops group state idle longer than maxIdle.
func (e *Engine) Sweep(now time.Time, maxIdle time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cutoff := now.Add(-maxIdle)
	for _, st := range e.states {
		for {
			back := st.lru.Back()
			if back == nil || !back.Value.(*group).lastSeen.Before(cutoff) {
				break
			}
			st.drop(back)
		}
	}
}

// Run sweeps idle state until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.Sweep(e.now(), 2*MaxWindow)
		}
	}
}

func sortStrings(s []string) { sort.Strings(s) }
