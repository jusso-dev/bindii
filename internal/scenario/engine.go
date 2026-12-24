package scenario

import (
	"container/list"
	"context"
	"fmt"
	"hash/maphash"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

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
}

// EngineOptions configure an Engine.
type EngineOptions struct {
	// Budget bounds evaluation time per event across all scenarios.
	Budget time.Duration
	// MaxKeysPerScenario bounds per-scenario group state (LRU).
	MaxKeysPerScenario int
	// PanicLimit disables a scenario after this many recovered panics.
	PanicLimit int
	Log        *slog.Logger
}

// Stats are engine counters.
type Stats struct {
	Events            uint64
	Matches           uint64
	BudgetExceeded    uint64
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
	e.mu.Unlock()
	e.set.Store(&scenarioSet{list: cp})
}

// Scenarios returns the active scenarios.
func (e *Engine) Scenarios() []*Scenario { return e.set.Load().list }

// Stats returns counters.
func (e *Engine) Stats() Stats {
	st := Stats{Events: e.events.Load(), Matches: e.matches.Load(), BudgetExceeded: e.budgetExceeded.Load(), Panics: e.panics.Load(), MatchesByScenario: map[string]uint64{}}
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
	set := e.set.Load()
	if len(set.list) == 0 {
		return nil
	}
	deadline := time.Now().Add(e.opts.Budget)
	base := FromEvent(ev, score, false)
	var out []Match
	e.mu.Lock()
	defer e.mu.Unlock()
	changed := e.sigs.changed(ev, &base)
	// Scenarios differ only in PayloadChanged (it depends on the groupby
	// field), so at most two inputs are built per event, not one each.
	same := newInput(&base)
	var differs input
	k := len(set.list)
	off := int(n % uint64(k))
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
		in := same
		if changed[groupKind(s.GroupBy)] {
			if differs.evt == nil {
				evt := base
				evt.PayloadChanged = true
				differs = newInput(&evt)
			}
			in = differs
		}
		m, ok := e.evalSafe(s, st, ev, in)
		if ok {
			st.matches++
			e.matches.Add(1)
			out = append(out, m)
		}
	}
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
}

// hit is one counted event: when it happened and, for distinct counting,
// a hash of the distinct value.
type hit struct {
	at time.Time
	h  uint64
}

type group struct {
	key      string
	level    float64 // leaky bucket level
	lastLeak time.Time
	hits     []hit        // distinct values (counter or leaky); at most MaxHitsPerGroup
	ring     *counterRing // counters without distinct: fixed-size time buckets
	step     int
	stepHits stepHits // events counted towards the current step
	seqStart time.Time
	lastStep time.Time
	lastFire time.Time
	lastSeen time.Time
}

func newScenState(s *Scenario, max int) *scenState {
	return &scenState{defHash: s.hash(), max: max, m: map[string]*list.Element{}, lru: list.New(), seed: maphash.MakeSeed()}
}

func (st *scenState) get(key string, now time.Time) *group {
	if el, ok := st.m[key]; ok {
		st.lru.MoveToFront(el)
		return el.Value.(*group)
	}
	for st.lru.Len() >= st.max {
		back := st.lru.Back()
		delete(st.m, back.Value.(*group).key)
		st.lru.Remove(back)
	}
	g := &group{key: key, lastLeak: now}
	st.m[key] = st.lru.PushFront(g)
	return g
}

// hitCap bounds the distinct hashes kept per group: enough to reach the
// distinct threshold or minimum and never more than MaxHitsPerGroup, so
// memory per scenario is at most max_keys * MaxHitsPerGroup * 24 bytes
// (about 60 MiB at the default 10,000 keys), and the per-event scan is
// bounded by the same constant.
func hitCap(s *Scenario) int {
	n := s.MinDistinct
	if s.Type == TypeCounter && s.Threshold > n {
		n = s.Threshold
	}
	if s.Type == TypeLeaky && s.Capacity+1 > n {
		n = s.Capacity + 1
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

func (r *counterRing) add(t time.Time) {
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
	r.counts[i]++
}

func (r *counterRing) total(now time.Time) int {
	cur := now.UnixNano() / r.width
	n := 0
	for i := range r.slots {
		if r.slots[i] > cur-ringBuckets && r.slots[i] <= cur {
			n += int(r.counts[i])
		}
	}
	return n
}

// oldest returns the start of the earliest bucket in the window that counts
// an event, or now.
func (r *counterRing) oldest(now time.Time) time.Time {
	cur := now.UnixNano() / r.width
	first := cur
	for i, c := range r.counts {
		if c > 0 && r.slots[i] > cur-ringBuckets && r.slots[i] < first {
			first = r.slots[i]
		}
	}
	if first == cur {
		return now
	}
	return time.Unix(0, first*r.width)
}

func (r *counterRing) reset() { *r = counterRing{width: r.width} }

func (st *scenState) process(s *Scenario, ev *scoring.Event, in input) (Match, bool) {
	now := ev.Time
	groupVal := s.groupBy(in.evt)
	if groupVal == "" {
		return Match{}, false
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
		} else {
			if !anyStep(s, in) {
				return Match{}, false
			}
			gr = st.get(groupVal, now)
		}
		gr.lastSeen = now
		fired = st.sequence(s, gr, in, now)
		if fired {
			return st.fire(s, gr, ev, groupVal, now)
		}
		return Match{}, false
	}

	// Trigger, leaky and counter: the filter runs before any state is
	// touched, so non-matching traffic never creates or evicts groups.
	ok, err := s.filter.match(in)
	if err != nil || !ok {
		return Match{}, false
	}
	if s.Type == TypeTrigger {
		g := st.get(groupVal, now)
		g.lastSeen = now
		return st.fire(s, g, ev, groupVal, now)
	}
	g := st.get(groupVal, now)
	g.lastSeen = now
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
		if s.distinct != nil {
			// Distinct values expire after a full drain of the bucket.
			g.hits = expire(g.hits, now.Add(-time.Duration(s.Capacity)*leak))
			if containsHash(g.hits, dh) {
				return Match{}, false // a repeat does not add to the bucket
			}
			g.hits = appendCapped(g.hits, hit{at: now, h: dh}, limit)
		}
		g.level++
		if g.level > float64(s.Capacity) && (s.MinDistinct == 0 || len(g.hits) >= s.MinDistinct) {
			fired = true
			g.level = 0
			g.hits = g.hits[:0]
		}
	case TypeCounter:
		count := 0
		if s.distinct != nil {
			g.hits = expire(g.hits, now.Add(-time.Duration(s.Window)))
			if i := indexHash(g.hits, dh); i >= 0 {
				if now.After(g.hits[i].at) {
					g.hits[i].at = now // refresh a repeated value
				}
			} else {
				g.hits = appendCapped(g.hits, hit{at: now, h: dh}, limit)
			}
			count = len(g.hits)
		} else {
			if g.ring == nil {
				g.ring = newCounterRing(time.Duration(s.Window))
			}
			g.ring.add(now)
			count = g.ring.total(now)
		}
		if count >= s.Threshold && (s.MinDistinct == 0 || count >= s.MinDistinct) {
			fired = true
			g.hits = g.hits[:0]
			if g.ring != nil {
				g.ring.reset()
			}
		}
	}
	if !fired {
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
	return out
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

func indexHash(hs []hit, h uint64) int {
	for i := range hs {
		if hs[i].h == h {
			return i
		}
	}
	return -1
}

func containsHash(hs []hit, h uint64) bool { return indexHash(hs, h) >= 0 }

func (st *scenState) fire(s *Scenario, g *group, ev *scoring.Event, groupVal string, now time.Time) (Match, bool) {
	if guard := time.Duration(s.ReentryGuard); guard > 0 && !g.lastFire.IsZero() && now.Sub(g.lastFire) < guard {
		return Match{}, false
	}
	m := st.match(s, ev, groupVal, now)
	if m.Key.Val == "" {
		return Match{}, false // no value for the decision scope (for example no session)
	}
	g.lastFire = now
	return m, true
}

// stepHits counts the events of one sequence step over a sliding window.
type stepHits struct {
	at []time.Time // at most MaxHitsPerGroup
	// Steps that need more than MaxHitsPerGroup events use fixed buckets,
	// and steps without a window only a number.
	ring  *counterRing
	n     int
	first time.Time
}

// add counts an event and returns the number now in the window and the time
// of the oldest of them.
func (h *stepHits) add(now time.Time, need int, window time.Duration) (int, time.Time) {
	switch {
	case window <= 0:
		if h.n++; h.n == 1 {
			h.first = now
		}
		return h.n, h.first
	case need > MaxHitsPerGroup:
		if h.ring == nil {
			h.ring = newCounterRing(window)
		}
		h.ring.add(now)
		return h.ring.total(now), h.ring.oldest(now)
	}
	// Events arrive out of order (a slow request completes late), so the
	// window ends at the latest one, not at this one.
	latest := now
	for _, t := range h.at {
		if t.After(latest) {
			latest = t
		}
	}
	if latest.Sub(now) > window {
		return len(h.at), slices.MinFunc(h.at, time.Time.Compare)
	}
	h.at = slices.DeleteFunc(h.at, func(t time.Time) bool { return latest.Sub(t) > window })
	if len(h.at) >= need {
		h.at = slices.Delete(h.at, 0, 1)
	}
	h.at = append(h.at, now)
	return len(h.at), slices.MinFunc(h.at, time.Time.Compare)
}

// pending reports whether events are being counted.
func (h *stepHits) pending(now time.Time, window time.Duration) bool {
	if window <= 0 {
		return h.n > 0
	}
	if h.ring != nil {
		return h.ring.total(now) > 0
	}
	return slices.ContainsFunc(h.at, func(t time.Time) bool { return now.Sub(t) <= window })
}

func (g *group) restart() { g.step, g.stepHits = 0, stepHits{} }

// sequence advances a group's progress through the steps and reports the
// last one's completion. Windows slide: an old event leaves the count, and
// does not hold the window where it started.
func (st *scenState) sequence(s *Scenario, g *group, in input, now time.Time) bool {
	window := time.Duration(s.Window)
	if g.step >= len(s.steps) || g.step > 0 && window > 0 && now.Sub(g.seqStart) > window {
		g.restart()
	}
	if step := s.steps[g.step]; g.step > 0 && step.MaxGap > 0 && now.Sub(g.lastStep) > step.MaxGap && !g.stepHits.pending(now, step.Window) {
		g.restart()
	}
	step := s.steps[g.step]
	if ok, err := step.Filter.match(in); err != nil {
		return false
	} else if !ok {
		if g.step > 0 {
			// More of the step before: max_gap runs from its last event.
			if again, err := s.steps[g.step-1].Filter.match(in); err == nil && again && now.After(g.lastStep) {
				g.lastStep = now
			}
		}
		return false
	}
	within := step.Window
	if g.step == 0 && window > 0 && (within <= 0 || within > window) {
		within = window // the whole sequence has to fit
	}
	n, oldest := g.stepHits.add(now, step.Count, within)
	if g.step == 0 {
		g.seqStart = oldest
	}
	if n < step.Count {
		return false
	}
	g.lastStep = now
	g.step++
	g.stepHits = stepHits{}
	if g.step < len(s.steps) {
		return false
	}
	g.restart()
	return true
}

func (st *scenState) match(s *Scenario, ev *scoring.Event, groupVal string, now time.Time) Match {
	var val string
	c := ev.Client
	switch s.scope {
	case scoring.KeyIP:
		if c.IP.IsValid() {
			val = c.IP.String()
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
		ASN: ev.Client.ASN, JA4: ev.Client.JA4, Path: ev.Path}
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
			delete(st.m, back.Value.(*group).key)
			st.lru.Remove(back)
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
