package decision

import (
	"container/heap"
	"context"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// Errors.
var (
	ErrNotFound      = errors.New("decision not found")
	ErrFull          = errors.New("decision store is full of manual decisions")
	ErrCursorExpired = errors.New("cursor is older than the retained change history; fetch a snapshot")
)

// DefaultMaxDecisions caps active decisions.
const DefaultMaxDecisions = 200000

// ringSize is how many changes are kept for streaming catch-up.
const ringSize = 100000

// Store is the decision store: an in-memory index serves lookups on the
// hot path, and changes are persisted asynchronously (see Persister).
type Store struct {
	now func() time.Time
	max int
	// exempt, when set, reports that a decision covers an allowlisted
	// client or network. Such decisions (all but enforce_in_shadow ones)
	// are marked Exempt: still enforced at L7, where the gate applies the
	// allowlist per request, but withheld from bouncers.
	exempt  atomic.Pointer[ExemptFunc]
	leftOut atomic.Pointer[func(d Decision, n int)]
	// adding is held for reading while a decision's exemption is computed
	// and stored, and reexempt while the stored ones are recomputed, so
	// that a verdict from before an allowlist change never overwrites one
	// from after it. Both are taken before mu.
	adding   sync.RWMutex
	reexempt sync.Mutex

	mu      sync.RWMutex
	byID    map[int64]*entry
	byKey   map[Key]*entry
	byValue map[scopeValue][]*entry
	cidrs   map[netip.Prefix][]*entry
	hosts   map[netip.Prefix][]*entry // ScopeClient decisions, by address or IPv6 /64
	bits    [2][]int                  // CIDR lengths present, longest first (v4, v6)
	tiers   [numTiers]expiryHeap
	nextID  int64
	cursor  int64
	// ring is a fixed-capacity circular buffer of recent changes: the
	// change with cursor c lives at ring[(c-base)%ringSize]. Appends are
	// O(1) and never copy.
	ring    []change
	base    int64 // cursor of the first change this process recorded
	changed chan struct{}

	persist Persister
	evicted atomic.Uint64
	// onCreate observers are told about every newly inserted decision
	// (not extensions), outside the lock.
	onCreate atomic.Pointer[[]func(Decision)]

	// Enforcement visibility for the Decision API (guarded by mu). In
	// shadow mode only enforce_in_shadow decisions reach bouncers; during
	// forced shadow only manual ones do.
	shadowMode bool
	forced     bool

	// removed remembers recently removed decisions (expired, deleted or
	// evicted) for operators; guarded by mu.
	removed    []Removed
	removedPos int
}

// Removed is a decision that left the store, and why.
type Removed struct {
	Decision
	RemovedAt time.Time `json:"removed_at"`
	Cause     string    `json:"cause"` // expired | deleted | evicted
}

// removedKeep is how many removed decisions are remembered.
const removedKeep = 1000

func (s *Store) noteRemovedLocked(d Decision, cause string) {
	r := Removed{Decision: d, RemovedAt: s.now(), Cause: cause}
	if len(s.removed) < removedKeep {
		s.removed = append(s.removed, r)
		return
	}
	s.removed[s.removedPos] = r
	s.removedPos = (s.removedPos + 1) % removedKeep
}

// RecentlyRemoved returns up to limit recently removed decisions matching
// f, most recent first.
func (s *Store) RecentlyRemoved(f Filter, limit int) []Removed {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Removed
	n := len(s.removed)
	for i := 0; i < n; i++ {
		// Walk backwards from the most recent entry.
		idx := (s.removedPos - 1 - i + n) % n
		if n < removedKeep {
			idx = n - 1 - i
		}
		r := s.removed[idx]
		if !f.match(r.Decision) {
			continue
		}
		out = append(out, r)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

type scopeValue struct {
	scope Scope
	value string
}

type entry struct {
	d     Decision
	tier  int
	index int // heap index
}

type change struct {
	cursor  int64
	d       Decision
	deleted bool
	// visibility marks a change of what is enforced (shadow mode, a
	// rollback), not of the decision.
	visibility bool
}

// Eviction tiers: feed decisions go first, manual decisions never.
const (
	tierFeed = iota
	tierCollab
	tierAuto
	tierManual
	numTiers
)

func tierOf(d Decision) int {
	switch d.Origin {
	case OriginFeed:
		return tierFeed
	case OriginCollab:
		return tierCollab
	case OriginManual:
		return tierManual
	}
	return tierAuto
}

type expiryHeap []*entry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].d.ExpiresAt.Before(h[j].d.ExpiresAt) }
func (h expiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *expiryHeap) Push(x any) {
	e := x.(*entry)
	e.index = len(*h)
	*h = append(*h, e)
}
func (h *expiryHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	e.index = -1
	*h = old[:n-1]
	return e
}

// Persister records changes durably. Implementations must not block for
// long: they are called with the store lock held.
type Persister interface {
	Upsert(d Decision)
	Remove(d Decision)
}

// cursorBits is the width of the per-boot change sequence in a cursor.
// The high bits hold the boot number, so a cursor from an earlier boot is
// always older than any cursor of the current one: a bouncer reconnecting
// after a Bindii restart is told to resynchronise instead of skipping
// changes, however far the persisted state lagged.
//
// Cursors are numbers in a public JSON API, and many parsers read those as
// doubles, so they must stay below 2^53: 17 billion changes in each of half
// a million runs.
const (
	cursorBits  = 34
	maxBootBits = 53 - cursorBits
)

// Options configure a store.
type Options struct {
	MaxDecisions int
	Now          func() time.Time
	Persister    Persister
	// Initial decisions (loaded from persistence) and counters.
	Initial []Decision
	NextID  int64
	// Boot numbers this process run (see DB.NextBoot); zero for in-memory
	// stores.
	Boot int64
}

// NewStore returns a store.
func NewStore(o Options) *Store {
	if o.MaxDecisions <= 0 {
		o.MaxDecisions = DefaultMaxDecisions
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	s := &Store{
		now: o.Now, max: o.MaxDecisions, persist: o.Persister,
		byID: map[int64]*entry{}, byKey: map[Key]*entry{}, byValue: map[scopeValue][]*entry{},
		cidrs: map[netip.Prefix][]*entry{}, hosts: map[netip.Prefix][]*entry{}, nextID: max(o.NextID, 1),
		changed: make(chan struct{}),
	}
	s.cursor = o.Boot << cursorBits
	s.base = s.cursor + 1
	now := s.now()
	live := make([]Decision, 0, len(o.Initial))
	at := make(map[Key]int, len(o.Initial))
	for _, d := range o.Initial {
		if d.ID >= s.nextID {
			s.nextID = d.ID + 1
		}
		if !d.ExpiresAt.After(now) {
			continue
		}
		// Two processes that shared a database may both have decided this.
		i, twice := at[KeyOf(d)]
		if !twice {
			at[KeyOf(d)] = len(live)
			live = append(live, d)
			continue
		}
		if outranks(d, live[i]) {
			live[i], d = d, live[i]
		}
		if s.persist != nil {
			s.persist.Remove(d)
		}
	}
	if len(live) > s.max {
		// Keep the strongest tier first (manual before automatic before
		// feed), then the longest remaining lifetime, and delete the rest
		// from persistence so later restarts agree.
		sort.Slice(live, func(i, j int) bool {
			if ti, tj := tierOf(live[i]), tierOf(live[j]); ti != tj {
				return ti > tj
			}
			return live[i].ExpiresAt.After(live[j].ExpiresAt)
		})
		for _, d := range live[s.max:] {
			if s.persist != nil {
				s.persist.Remove(d)
			}
		}
		live = live[:s.max]
	}
	for _, d := range live {
		s.insertLocked(d)
	}
	return s
}

// outranks reports whether a is to be kept rather than b, which has the same
// key: one that is enforced, then an operator's, then the one that lasts.
func outranks(a, b Decision) bool {
	if a.Shadow != b.Shadow {
		return b.Shadow
	}
	if ta, tb := tierOf(a), tierOf(b); ta != tb {
		return ta > tb
	}
	return a.ExpiresAt.After(b.ExpiresAt)
}

// ExemptFunc reports whether a decision is wholly covered by the
// allowlist (exempt), or, for a CIDR, which allowlisted networks lie
// inside it (except).
type ExemptFunc func(Decision) (exempt bool, except []string)

// maxExcept bounds the exceptions on one decision. A CIDR containing more
// allowlisted networks keeps the widest maxExcept exceptions (covering the
// most addresses); the narrower remainder stays blocked at bouncers and is
// reported to OnLeftOut, while L7 still applies the full allowlist.
const maxExcept = 64

// SetExempt installs the allowlist exemption check.
func (s *Store) SetExempt(f ExemptFunc) { s.exempt.Store(&f) }

// OnLeftOut registers what is told how many exceptions a decision cannot carry,
// each time they are worked out. It must not call the store.
func (s *Store) OnLeftOut(f func(d Decision, n int)) { s.leftOut.Store(&f) }

// exemption evaluates f for d.
func (s *Store) exemption(f ExemptFunc, d Decision) (bool, []string) {
	if d.EnforceInShadow {
		return false, nil
	}
	ex, except := f(d)
	if ex {
		return true, nil
	}
	if len(except) == 0 {
		return false, nil
	}
	// Widest first, skipping exceptions inside one already kept, so the
	// cap is spent on addresses that would otherwise stay blocked.
	ps := make([]netip.Prefix, 0, len(except))
	for _, x := range except {
		if p, err := netip.ParsePrefix(x); err == nil {
			ps = append(ps, p.Masked())
		}
	}
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Bits() != ps[j].Bits() {
			return ps[i].Bits() < ps[j].Bits()
		}
		return ps[i].Addr().Less(ps[j].Addr())
	})
	ps = slices.Compact(ps) // an allowlisted address may be remembered as well
	out := make([]string, 0, min(len(ps), maxExcept))
	// There can be 100,000 of them, so each is looked up in what is kept rather
	// than compared with all of it.
	kept := make(map[netip.Prefix]bool, maxExcept)
	var lengths []int // of the kept ones, each once
	left := 0
	for _, p := range ps {
		inside := false
		for _, b := range lengths {
			if k, err := p.Addr().Prefix(b); err == nil && kept[k] {
				inside = true
				break
			}
		}
		if inside {
			continue
		}
		if len(kept) == maxExcept {
			left++
			continue
		}
		kept[p] = true
		if n := len(lengths); n == 0 || lengths[n-1] != p.Bits() { // they come in order
			lengths = append(lengths, p.Bits())
		}
		out = append(out, p.String())
	}
	if tell := s.leftOut.Load(); left > 0 && tell != nil {
		(*tell)(d, left)
	}
	sort.Strings(out)
	return false, out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Len returns the number of active decisions.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byID)
}

// Evicted returns decisions evicted to stay under the cap.
func (s *Store) Evicted() uint64 { return s.evicted.Load() }

// Cursor returns the latest change cursor.
func (s *Store) Cursor() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cursor
}

// Add adds or extends a decision. A decision with the same scope, value
// and action extends the existing one (the later expiry wins) instead of
// adding a duplicate; an enforcing decision upgrades a shadow one and is
// never downgraded by a later shadow decision.
func (s *Store) Add(ctx context.Context, d Decision) (Decision, error) {
	out, created, err := s.add(ctx, d)
	if created {
		if obs := s.onCreate.Load(); obs != nil {
			for _, f := range *obs {
				f(out)
			}
		}
	}
	return out, err
}

func (s *Store) add(_ context.Context, d Decision) (Decision, bool, error) {
	if d.CreatedAt.IsZero() {
		d.CreatedAt = s.now()
	}
	if err := Normalise(&d); err != nil {
		return Decision{}, false, err
	}
	s.adding.RLock()
	defer s.adding.RUnlock()
	d.Exempt, d.Except = false, nil
	if f := s.exempt.Load(); f != nil {
		d.Exempt, d.Except = s.exemption(*f, d)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.byKey[KeyOf(d)]
	if ok && !cur.d.ExpiresAt.After(s.now()) {
		s.expireLocked(cur) // not swept yet: there is nothing left to extend
		ok = false
	}
	if ok {
		c := cur.d
		changed := false
		if c.Shadow && !d.Shadow {
			// What was enforced for nobody has no lifetime to keep.
			c.Shadow, c.Reason, c.Scenario, c.Origin, c.ExpiresAt = false, d.Reason, d.Scenario, d.Origin, d.ExpiresAt
			changed = true
		}
		if d.Origin == OriginManual && c.Origin != OriginManual {
			// An operator confirming an automatic decision takes it over: it
			// becomes manual (never evicted, kept during forced shadow).
			c.Origin, c.Reason, c.Scenario, c.Shadow = OriginManual, d.Reason, d.Scenario, false
			changed = true
		}
		s.retierLocked(cur, tierOf(c))
		if d.EnforceInShadow && !c.EnforceInShadow {
			c.EnforceInShadow, c.Exempt, c.Except = true, false, nil
			changed = true
		}
		if d.ExpiresAt.After(c.ExpiresAt) && (d.Shadow == c.Shadow || !d.Shadow) {
			c.ExpiresAt = d.ExpiresAt
			changed = true
		}
		if changed {
			cur.d = c
			heap.Fix(&s.tiers[cur.tier], cur.index)
			s.recordLocked(c, false)
		}
		return c, false, nil
	}
	if len(s.byID) >= s.max && s.sweepLocked() == 0 && !s.evictLocked(tierOf(d)) {
		return Decision{}, false, ErrFull
	}
	d.ID = s.nextID
	s.nextID++
	s.insertLocked(d)
	s.recordLocked(d, false)
	return d, true, nil
}

// OnCreate registers an observer for newly created decisions. Observers
// must be fast and must not block; they run on the caller's goroutine.
func (s *Store) OnCreate(f func(Decision)) {
	for {
		old := s.onCreate.Load()
		var next []func(Decision)
		if old != nil {
			next = append(next, (*old)...)
		}
		next = append(next, f)
		if s.onCreate.CompareAndSwap(old, &next) {
			return
		}
	}
}

func (s *Store) retierLocked(e *entry, t int) {
	if e.tier == t {
		return
	}
	heap.Remove(&s.tiers[e.tier], e.index)
	e.tier = t
	heap.Push(&s.tiers[t], e)
}

func (s *Store) insertLocked(d Decision) {
	e := &entry{d: d, tier: tierOf(d)}
	s.byID[d.ID] = e
	s.byKey[KeyOf(d)] = e
	heap.Push(&s.tiers[e.tier], e)
	if d.Scope == ScopeCIDR {
		p, _ := netip.ParsePrefix(d.Value) // validated by Normalise
		s.cidrs[p] = append(s.cidrs[p], e)
		fam := 0
		if p.Addr().Is6() {
			fam = 1
		}
		found := false
		for _, b := range s.bits[fam] {
			if b == p.Bits() {
				found = true
			}
		}
		if !found {
			s.bits[fam] = append(s.bits[fam], p.Bits())
			sort.Sort(sort.Reverse(sort.IntSlice(s.bits[fam])))
		}
		return
	}
	if d.Scope == ScopeClient {
		host, _, _ := SplitClient(d.Value) // validated by Normalise
		s.hosts[host] = append(s.hosts[host], e)
	}
	sv := scopeValue{d.Scope, d.Value}
	s.byValue[sv] = append(s.byValue[sv], e)
}

func removeEntry(list []*entry, e *entry) []*entry {
	for i, x := range list {
		if x == e {
			list[i] = list[len(list)-1]
			list[len(list)-1] = nil
			return list[:len(list)-1]
		}
	}
	return list
}

func (s *Store) removeLocked(e *entry) {
	d := e.d
	delete(s.byID, d.ID)
	delete(s.byKey, KeyOf(d))
	if e.index >= 0 {
		heap.Remove(&s.tiers[e.tier], e.index)
	}
	if d.Scope == ScopeCIDR {
		p, _ := netip.ParsePrefix(d.Value)
		if l := removeEntry(s.cidrs[p], e); len(l) > 0 {
			s.cidrs[p] = l
		} else {
			delete(s.cidrs, p)
		}
		return
	}
	if d.Scope == ScopeClient {
		host, _, _ := SplitClient(d.Value)
		if l := removeEntry(s.hosts[host], e); len(l) > 0 {
			s.hosts[host] = l
		} else {
			delete(s.hosts, host)
		}
	}
	sv := scopeValue{d.Scope, d.Value}
	if l := removeEntry(s.byValue[sv], e); len(l) > 0 {
		s.byValue[sv] = l
	} else {
		delete(s.byValue, sv)
	}
}

// evictLocked removes the decision with the shortest remaining expiry from
// the lowest tier at or below t (feed first, manual never). It reports
// false when nothing may be evicted.
func (s *Store) evictLocked(t int) bool {
	limit := min(t, tierManual-1)
	for tier := 0; tier <= limit; tier++ {
		if s.tiers[tier].Len() > 0 {
			e := s.tiers[tier][0]
			s.removeLocked(e)
			s.recordLocked(e.d, true)
			s.noteRemovedLocked(e.d, "evicted")
			s.evicted.Add(1)
			return true
		}
	}
	return false
}

// visibleLocked reports whether bouncers should enforce d now.
func (s *Store) visibleLocked(d Decision) bool {
	switch {
	case d.Shadow, d.Exempt:
		return false
	case d.EnforceInShadow:
		return true
	case s.shadowMode:
		return false
	case s.forced:
		return d.Origin == OriginManual
	}
	return true
}

// SetEnforcement updates the rollout state the Decision API follows. A
// change emits deltas: decisions that stop being enforced are streamed as
// deleted, and ones that become enforced again as new, so bouncers follow
// shadow mode and automatic rollback.
func (s *Store) SetEnforcement(shadowMode, forced bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shadowMode == shadowMode && s.forced == forced {
		return
	}
	before := make(map[int64]bool, len(s.byID))
	for id, e := range s.byID {
		before[id] = s.visibleLocked(e.d)
	}
	s.shadowMode, s.forced = shadowMode, forced
	ids := make([]int64, 0, len(s.byID))
	for id := range s.byID {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		e := s.byID[id]
		if now := s.visibleLocked(e.d); now != before[id] {
			s.appendChangeLocked(change{d: e.d, deleted: !now, visibility: true})
		}
	}
	s.wakeLocked()
}

func (s *Store) recordLocked(d Decision, deleted bool) {
	s.appendChangeLocked(change{d: d, deleted: deleted})
	if s.persist != nil {
		if deleted {
			s.persist.Remove(d)
		} else {
			s.persist.Upsert(d)
		}
	}
	s.wakeLocked()
}

func (s *Store) appendChangeLocked(c change) {
	s.cursor++
	c.cursor = s.cursor
	if len(s.ring) < ringSize {
		s.ring = append(s.ring, c)
		return
	}
	s.ring[(s.cursor-s.base)%ringSize] = c
}

// oldestLocked returns the oldest retained cursor.
func (s *Store) oldestLocked() int64 {
	if len(s.ring) < ringSize {
		return s.base
	}
	return s.cursor - ringSize + 1
}

func (s *Store) at(c int64) *change { return &s.ring[(c-s.base)%ringSize] }

func (s *Store) wakeLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// Reexempt recomputes the allowlist exemption of every stored decision
// after the allowlist changes, in both directions: newly exempt decisions
// are streamed to bouncers as deleted, and decisions whose client left the
// allowlist as new. The exemption check runs outside the store lock. It
// returns the number changed.
func (s *Store) Reexempt() int {
	f := s.exempt.Load()
	if f == nil {
		return 0
	}
	defer s.beginReexempt()()
	s.mu.RLock()
	snap := make([]Decision, 0, len(s.byID))
	for _, e := range s.byID {
		snap = append(snap, e.d)
	}
	s.mu.RUnlock()
	return s.applyExemption(*f, snap)
}

// ReexemptAddr re-evaluates only the decisions that can involve ip: its ip
// and client decisions and the cidr decisions containing it. It is the cheap path
// when a single client's allowlist status changes.
func (s *Store) ReexemptAddr(ip netip.Addr) int {
	f := s.exempt.Load()
	if f == nil || !ip.IsValid() {
		return 0
	}
	ip = ip.Unmap()
	defer s.beginReexempt()()
	s.mu.RLock()
	var cand []Decision
	for _, e := range s.byValue[scopeValue{ScopeIP, ip.String()}] {
		cand = append(cand, e.d)
	}
	for _, e := range s.hosts[identity.HostNet(ip)] {
		cand = append(cand, e.d)
	}
	fam := 0
	if ip.Is6() {
		fam = 1
	}
	for _, b := range s.bits[fam] {
		if p, err := ip.Prefix(b); err == nil {
			for _, e := range s.cidrs[p] {
				cand = append(cand, e.d)
			}
		}
	}
	s.mu.RUnlock()
	return s.applyExemption(*f, cand)
}

// beginReexempt keeps re-evaluations apart and waits for adds that may have
// asked the allowlist before it changed. The caller runs what it returns
// when done.
func (s *Store) beginReexempt() (end func()) {
	s.reexempt.Lock()
	s.adding.Lock()
	s.adding.Unlock() //nolint:staticcheck // a barrier, not a critical section
	return s.reexempt.Unlock
}

func (s *Store) applyExemption(f ExemptFunc, cand []Decision) int {
	type ex struct {
		exempt bool
		except []string
	}
	want := make(map[int64]ex, len(cand))
	for _, d := range cand {
		e, x := s.exemption(f, d)
		want[d.ID] = ex{e, x}
	}
	ids := make([]int64, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, id := range ids {
		e, ok := s.byID[id]
		w := want[id]
		if !ok || e.d.EnforceInShadow || (e.d.Exempt == w.exempt && sameStrings(e.d.Except, w.except)) {
			continue
		}
		e.d.Exempt, e.d.Except = w.exempt, w.except
		s.recordLocked(e.d, false)
		n++
	}
	return n
}

// Delete removes a decision.
func (s *Store) Delete(_ context.Context, id int64) (Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byID[id]
	if !ok {
		return Decision{}, ErrNotFound
	}
	s.removeLocked(e)
	s.recordLocked(e.d, true)
	s.noteRemovedLocked(e.d, "deleted")
	return e.d, nil
}

// Get returns a decision by ID.
func (s *Store) Get(id int64) (Decision, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.byID[id]
	if !ok {
		return Decision{}, false
	}
	return e.d, true
}

func (s *Store) expireLocked(e *entry) {
	s.removeLocked(e)
	s.recordLocked(e.d, true)
	s.noteRemovedLocked(e.d, "expired")
}

// Sweep removes expired decisions and records delete deltas. It returns
// the number removed.
func (s *Store) Sweep() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sweepLocked()
}

func (s *Store) sweepLocked() int {
	now := s.now()
	n := 0
	for t := range s.tiers {
		h := &s.tiers[t]
		for h.Len() > 0 && !(*h)[0].d.ExpiresAt.After(now) {
			s.expireLocked((*h)[0])
			n++
		}
	}
	return n
}

// Run sweeps expired decisions every second until ctx ends.
func (s *Store) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Sweep()
		}
	}
}

// Lookup returns the highest-priority active decision matching the client
// (IP, CIDRs containing the IP, correlation key unless common, session,
// JA4 and ASN).
func (s *Store) Lookup(c identity.Client, session string) (Decision, bool) {
	return s.LookupAt(c, session, s.now())
}

// LookupAt is Lookup at a given time.
func (s *Store) LookupAt(c identity.Client, session string, now time.Time) (Decision, bool) {
	return s.LookupWithout(c, session, now, "")
}

// LookupWithout is LookupAt ignoring decisions with the given action (for
// example challenge decisions for a client holding a valid pass, so a
// lower-priority block still applies).
func (s *Store) LookupWithout(c identity.Client, session string, now time.Time, skip string) (Decision, bool) {
	best, _, ok := s.Match(c, session, now, Skip{Action: skip})
	return best, ok
}

// Match is LookupWithout that also returns the strongest enforce_in_shadow
// decision when a stronger one without the flag outranks it. Where that one
// is waived (shadow mode, an allowlisted client), the returned one is not.
func (s *Store) Match(c identity.Client, session string, now time.Time, skip Skip) (best Decision, always *Decision, found bool) {
	consider := func(list []*entry) {
		for _, e := range list {
			if !e.d.ExpiresAt.After(now) || skip.match(&e.d) {
				continue
			}
			if !found || Priority(e.d, best) {
				best, found = e.d, true
			}
			if e.d.EnforceInShadow && ActionRank(e.d.Action) > 1 && (always == nil || Priority(e.d, *always)) {
				d := e.d
				always = &d
			}
		}
	}
	ip := c.IP.Unmap().WithZone("")
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.byID) == 0 {
		return Decision{}, nil, false
	}
	if ip.IsValid() {
		consider(s.byValue[scopeValue{ScopeIP, ip.String()}])
		fam := 0
		if ip.Is6() {
			fam = 1
		}
		for _, b := range s.bits[fam] {
			if p, err := ip.Prefix(b); err == nil {
				consider(s.cidrs[p])
			}
		}
	}
	for _, key := range [...]string{c.CorrelationKey, c.OwnKey} {
		if key != "" && !c.CommonKey {
			consider(s.byValue[scopeValue{ScopeCorrelation, key}])
		}
		if key != "" && len(s.hosts) > 0 && ip.IsValid() {
			consider(s.byValue[scopeValue{ScopeClient, ClientValue(ip, key)}])
		}
	}
	if part := c.Part(); part != "" && len(s.hosts) > 0 && ip.IsValid() {
		consider(s.byValue[scopeValue{ScopeClient, ClientValue(ip, part)}])
	}
	if session != "" {
		consider(s.byValue[scopeValue{ScopeSession, session}])
	}
	if c.JA4 != "" {
		consider(s.byValue[scopeValue{ScopeJA4, c.JA4}])
	}
	if c.ASN != 0 {
		consider(s.byValue[scopeValue{ScopeASN, strconv.FormatUint(uint64(c.ASN), 10)}])
	}
	if best.EnforceInShadow {
		always = nil
	}
	return best, always, found
}

// matchLocked applies f and, unless shadow decisions are requested,
// current enforcement visibility.
func (s *Store) matchLocked(d Decision, f Filter) bool {
	if !f.match(d) {
		return false
	}
	return f.IncludeShadow || s.visibleLocked(d)
}

// List returns active decisions matching f, newest first.
func (s *Store) List(_ context.Context, f Filter) ([]Decision, error) {
	now := s.now()
	s.mu.RLock()
	out := make([]Decision, 0, min(len(s.byID), 1024))
	for _, e := range s.byID {
		if !e.d.ExpiresAt.After(now) || !s.matchLocked(e.d, f) {
			continue
		}
		out = append(out, e.d)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// Counts returns the number of active decisions by origin and by action,
// in one pass under the read lock without copying decisions.
func (s *Store) Counts() (total int, byOrigin, byAction map[string]int) {
	now := s.now()
	byOrigin, byAction = map[string]int{}, map[string]int{}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.byID {
		if !e.d.ExpiresAt.After(now) {
			continue
		}
		total++
		byOrigin[e.d.Origin]++
		byAction[e.d.Action]++
	}
	return total, byOrigin, byAction
}

// CountsByScopeAction returns active decisions by scope and action.
func (s *Store) CountsByScopeAction() map[[2]string]int {
	now := s.now()
	out := map[[2]string]int{}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.byID {
		if e.d.ExpiresAt.After(now) {
			out[[2]string{string(e.d.Scope), e.d.Action}]++
		}
	}
	return out
}

// Find returns up to limit active decisions (newest first) matching f
// and keep, copying only the matches.
func (s *Store) Find(f Filter, keep func(Decision) bool, limit int) []Decision {
	now := s.now()
	s.mu.RLock()
	ids := make([]int64, 0, 64)
	for id, e := range s.byID {
		if !e.d.ExpiresAt.After(now) || !s.matchLocked(e.d, f) || (keep != nil && !keep(e.d)) {
			continue
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] > ids[j] })
	if limit > 0 && len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]Decision, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.byID[id].d)
	}
	s.mu.RUnlock()
	return out
}

// Snapshot returns every active decision matching f and the cursor it is
// consistent with.
func (s *Store) Snapshot(f Filter) ([]Decision, int64) {
	now := s.now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Decision, 0, len(s.byID))
	for _, e := range s.byID {
		if e.d.ExpiresAt.After(now) && s.matchLocked(e.d, f) {
			out = append(out, e.d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, s.cursor
}

// Changes returns the delta after cursor since (up to limit changes),
// filtered by f. Deleted entries are reported for every matching scope,
// whatever their shadow state (a bouncer ignores IDs it does not hold).
// It returns ErrCursorExpired when since is older than the retained
// history or newer than the current cursor (a cursor from before a
// restart).
func (s *Store) Changes(since int64, f Filter, limit int) (Delta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.changesLocked(since, f, limit)
}

func (s *Store) changesLocked(since int64, f Filter, limit int) (Delta, error) {
	if since > s.cursor || (since < s.oldestLocked()-1 && since != s.cursor) {
		return Delta{}, ErrCursorExpired
	}
	end := s.cursor
	if limit > 0 {
		end = min(end, since+int64(limit))
	}
	d := Delta{Cursor: end}
	// Walk backwards and keep the last change of each decision: clients
	// apply a delta's deletions before its additions, so one that was added
	// and then deleted must not appear in both.
	seen := make(map[int64]bool)
	for cur := end; cur > since; cur-- {
		c := s.at(cur)
		if seen[c.d.ID] || c.visibility && f.IncludeShadow {
			continue // the latter see decisions that are not enforced too
		}
		seen[c.d.ID] = true
		if len(f.Scopes) > 0 && !containsScope(f.Scopes, c.d.Scope) {
			continue
		}
		if c.deleted || !s.matchLocked(c.d, f) {
			// Visibility is evaluated now, not as of the change: a replayed
			// change for a decision that is no longer visible (since made
			// shadow or exempt, for example) is reported deleted, never as
			// a stale "new". A bouncer ignores IDs it does not hold.
			d.Deleted = append(d.Deleted, Deleted{ID: c.d.ID, Scope: c.d.Scope, Value: c.d.Value})
			continue
		}
		d.New = append(d.New, c.d)
	}
	slices.Reverse(d.New)
	slices.Reverse(d.Deleted)
	return d, nil
}

// Stream sends deltas after since, filtered by f, until ctx ends. A delta
// with no changes is never sent. If the stream falls behind the retained
// history, it sends a delta with Resync set and closes.
func (s *Store) Stream(ctx context.Context, since int64, f Filter) (<-chan Delta, error) {
	s.mu.RLock()
	_, err := s.changesLocked(since, Filter{}, 1)
	s.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	out := make(chan Delta, 4)
	go func() {
		defer close(out)
		cur := since
		for {
			s.mu.RLock()
			wait := s.changed
			d, err := s.changesLocked(cur, f, 1000)
			s.mu.RUnlock()
			if err != nil {
				select {
				case out <- Delta{Cursor: cur, Resync: true}:
				case <-ctx.Done():
				}
				return
			}
			if d.Cursor != cur {
				cur = d.Cursor
				if len(d.New) > 0 || len(d.Deleted) > 0 {
					select {
					case out <- d:
					case <-ctx.Done():
						return
					}
				}
				continue
			}
			select {
			case <-wait:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}
