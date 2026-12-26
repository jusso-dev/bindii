package rollout

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// bucketWidth is the resolution of the rollback counters.
const bucketWidth = 10 * time.Second

// baselineSpan is the trailing period the baseline rate covers.
const baselineSpan = 24 * time.Hour

const ringSize = int(baselineSpan / bucketWidth)

// maxScenariosPerBucket bounds per-bucket scenario attribution.
const maxScenariosPerBucket = 64

// BreakerSettings configure the rollback breaker.
type BreakerSettings struct {
	Enabled       bool
	Window        time.Duration
	MaxRate       float64
	Multiplier    float64
	MinRequests   int
	Cooldown      time.Duration
	AutoResume    bool
	ScenarioShare float64
}

type bucket struct {
	epoch    atomic.Int64 // bucket index since the Unix epoch, plus one
	total    atomic.Uint64
	would    atomic.Uint64
	over     atomic.Uint64 // of clients that have had their share, and in neither
	excluded atomic.Bool   // recorded while tripped: kept out of the baseline

	mu        sync.Mutex
	scenarios map[string]uint64
	// staged counts matches of staged (shadow) feed content per
	// scenario: they are not enforced, but promotion is judged on them.
	staged map[string]uint64
}

// maxPerClient is how many requests of one client that would be stopped count in
// a window. The breaker is for visitors who are stopped by mistake, and these
// give up soon. An attacker goes on, and without this would only have to do that
// for long enough to have everybody's protection switched off.
const maxPerClient = 10

// maxClients bounds the clients that are counted.
const maxClients = 16384

// clients counts the requests of each client that would be stopped.
type clients struct {
	mu   sync.Mutex
	seen map[netip.Prefix]counted
}

type counted struct {
	since time.Time
	n     int
}

// loud counts a request, and reports whether the client has had its share in the
// window. A client without an address has none.
func (c *clients) loud(client netip.Prefix, now time.Time, window time.Duration) bool {
	if !client.IsValid() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	x, ok := c.seen[client]
	if !ok && len(c.seen) >= maxClients {
		for k, v := range c.seen { // those that are over, or else any, as the order is random
			if delete(c.seen, k); now.Sub(v.since) < window {
				break
			}
		}
	}
	if c.seen == nil {
		c.seen = map[netip.Prefix]counted{}
	}
	if !ok || now.Sub(x.since) >= window {
		x = counted{since: now}
	}
	x.n++
	c.seen[client] = x
	return x.n > maxPerClient
}

// forget gives all clients their share again.
func (c *clients) forget() {
	c.mu.Lock()
	c.seen = nil
	c.mu.Unlock()
}

// State is the breaker state.
type State struct {
	Tripped   bool      `json:"tripped"`
	TrippedAt time.Time `json:"tripped_at,omitzero"`
	Reason    string    `json:"reason,omitempty"`
	ResumedAt time.Time `json:"resumed_at,omitzero"`
	ResumedBy string    `json:"resumed_by,omitempty"`
}

// Rates summarise the counters at evaluation time.
type Rates struct {
	WindowTotal   uint64  `json:"window_requests"`
	WindowWould   uint64  `json:"window_would_enforce"`
	WindowRate    float64 `json:"window_rate"`
	BaselineTotal uint64  `json:"baseline_requests"`
	BaselineRate  float64 `json:"baseline_rate"`
	BaselineValid bool    `json:"baseline_valid"`

	over uint64 // see bucket
}

// Event reports a breaker transition.
type Event struct {
	Tripped bool
	Reason  string
	Rates   Rates
	Time    time.Time
	By      string // "operator" or "auto" for resumes
}

type update struct {
	at     time.Time
	source string
	names  map[string]bool
}

// Breaker trips to forced shadow when the enforcement rate is abnormal.
// The caller records, for every request, whether enforce mode would
// enforce on it (non-allowlisted detections), independent of the current
// mode and of forced shadow. The rate is therefore the enforced rate in
// enforce mode and an estimate of what canary clients experience
// in canary mode, and the baseline stays comparable across promotions.
type Breaker struct {
	now  func() time.Time
	ring []bucket

	mu       sync.Mutex
	settings BreakerSettings
	state    State
	updates  []update
	onChange []func(Event)
	// fresh starts the rate window after a resume: rates count only from
	// the next bucket on.
	fresh time.Time

	tripped atomic.Bool

	// live and trial are the clients that would be stopped, and those that
	// staged content would stop.
	live, trial clients
}

// NewBreaker returns a breaker.
func NewBreaker(s BreakerSettings, now func() time.Time) *Breaker {
	if now == nil {
		now = time.Now
	}
	return &Breaker{now: now, ring: make([]bucket, ringSize), settings: s}
}

// Apply updates the settings.
func (b *Breaker) Apply(s BreakerSettings) {
	b.mu.Lock()
	b.settings = s
	b.mu.Unlock()
}

// OnChange registers a transition callback. Callbacks run without the
// breaker lock held.
func (b *Breaker) OnChange(f func(Event)) {
	b.mu.Lock()
	b.onChange = append(b.onChange, f)
	b.mu.Unlock()
}

// Restore loads persisted state.
func (b *Breaker) Restore(s State) {
	b.mu.Lock()
	b.state = s
	b.fresh = afterBucket(s.ResumedAt)
	b.mu.Unlock()
	b.tripped.Store(s.Tripped)
}

// State returns the current state.
func (b *Breaker) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// ScenarioShare returns the configured share an update must hold to be
// blamed for a spike.
func (b *Breaker) ScenarioShare() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.settings.ScenarioShare
}

// Window returns the configured rate window.
func (b *Breaker) Window() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.settings.Window
}

// Tripped reports whether enforcement is forced to shadow. It is cheap
// enough for the request path.
func (b *Breaker) Tripped() bool { return b.tripped.Load() }

func (b *Breaker) slot(t time.Time) *bucket {
	idx := t.UnixNano() / int64(bucketWidth)
	bk := &b.ring[int(idx%int64(ringSize))]
	want := idx + 1
	if bk.epoch.Load() != want {
		// Reset before publishing the new epoch, so no increment for the
		// new period lands before the reset.
		bk.mu.Lock()
		if bk.epoch.Load() != want {
			bk.total.Store(0)
			bk.would.Store(0)
			bk.over.Store(0)
			bk.excluded.Store(false)
			bk.scenarios = nil
			bk.staged = nil
			bk.epoch.Store(want)
		}
		bk.mu.Unlock()
	}
	return bk
}

// Record counts one request. would reports that the detections would
// enforce on this client; scenario attributes it. Of a client that goes on and
// on although it would be stopped, only the first maxPerClient requests in a
// window count, and the others not at all. Increments are lock-free;
// one racing with the bucket reset at a 10-second boundary may be lost,
// which only affects counting accuracy marginally.
func (b *Breaker) Record(would bool, scenario string, client netip.Prefix) {
	now := b.now()
	bk := b.slot(now)
	if would && b.live.loud(client, now, b.Window()) {
		bk.over.Add(1)
		return
	}
	bk.total.Add(1)
	if !would {
		return
	}
	bk.would.Add(1)
	if scenario == "" {
		return
	}
	bk.mu.Lock()
	if bk.scenarios == nil {
		bk.scenarios = map[string]uint64{}
	}
	if _, ok := bk.scenarios[scenario]; !ok && len(bk.scenarios) >= maxScenariosPerBucket {
		scenario = "(other)"
	}
	bk.scenarios[scenario]++
	bk.mu.Unlock()
}

// Share returns the share of would-be enforcement attributed to names in
// the last window.
func (b *Breaker) Share(names []string) float64 {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	now := b.now()
	b.mu.Lock()
	w := b.settings.Window
	b.mu.Unlock()
	_, would, _, attributed := b.sum(now.Add(-w+bucketWidth), now, set)
	if would == 0 {
		return 0
	}
	return float64(attributed) / float64(would)
}

// RecordStaged counts a would-be enforcement by staged content (a feed
// in its shadow period). It is kept apart from the live rate. No client counts
// more than in Record, or an attacker could keep a feed from being used.
func (b *Breaker) RecordStaged(scenario string, client netip.Prefix) {
	if scenario == "" || b.trial.loud(client, b.now(), b.Window()) {
		return
	}
	bk := b.slot(b.now())
	bk.mu.Lock()
	if bk.staged == nil {
		bk.staged = map[string]uint64{}
	}
	if _, ok := bk.staged[scenario]; !ok && len(bk.staged) >= maxScenariosPerBucket {
		scenario = "(other)"
	}
	bk.staged[scenario]++
	bk.mu.Unlock()
}

// StagedClean reports whether staged content attributed to names stays
// within the rollback thresholds: the rate is what live enforcement would
// have been with the staged matches enforced on top (live would-be plus
// staged, over all requests). It is judged as the live breaker would have
// judged it: since since by the thresholds of a post-update spike, and over
// the last window by the ordinary ones, or a spike late in a long trial would
// disappear in the average. It is not blamed for what live content does.
func (b *Breaker) StagedClean(names []string, since time.Time) (bool, string) {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	now := b.now()
	b.mu.Lock()
	s := b.settings
	b.mu.Unlock()
	if !s.Enabled {
		return true, ""
	}
	r := b.rates(now, time.Time{}, s)
	last := now.Add(-s.Window + bucketWidth)
	if last.Before(since) {
		last = since
	}
	for _, span := range []struct {
		from   time.Time
		factor float64
	}{{since, 0.5}, {last, 1}} {
		total, would, _, _ := b.sum(span.from, now, nil)
		staged := b.sumStaged(span.from, now, set)
		if total < uint64(max(s.MinRequests, 1)) || staged == 0 {
			continue
		}
		// What is live is to blame if it crosses the thresholds by itself, or
		// makes up nearly all of what does.
		if bad, _ := abnormal(float64(would)/float64(total), r, s, span.factor); bad || float64(would) > s.ScenarioShare*float64(would+staged) {
			continue
		}
		if bad, why := abnormal(float64(would+staged)/float64(total), r, s, span.factor); bad {
			return false, fmt.Sprintf("staged content would have caused %d enforcements (%s)", staged, why)
		}
	}
	return true, ""
}

// sumStaged adds up the staged matches of names in the buckets covering
// [from, to].
func (b *Breaker) sumStaged(from, to time.Time, names map[string]bool) (staged uint64) {
	start := from.UnixNano() / int64(bucketWidth)
	end := to.UnixNano() / int64(bucketWidth)
	if end-start >= int64(ringSize) {
		start = end - int64(ringSize) + 1
	}
	for i := start; i <= end; i++ {
		bk := &b.ring[int(i%int64(ringSize))]
		if bk.epoch.Load() != i+1 {
			continue
		}
		bk.mu.Lock()
		for n, c := range bk.staged {
			if names[n] {
				staged += c
			}
		}
		bk.mu.Unlock()
	}
	return staged
}

// NoteUpdate records that scenarios (or a feed) changed, so a spike they
// cause right after the update trips the breaker at lower thresholds.
func (b *Breaker) NoteUpdate(source string, names []string) {
	if len(names) == 0 {
		return
	}
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	b.mu.Lock()
	b.updates = append(b.updates, update{at: b.now(), source: source, names: set})
	if len(b.updates) > 16 {
		b.updates = b.updates[len(b.updates)-16:]
	}
	b.mu.Unlock()
}

// afterBucket returns the start of the bucket after t's bucket (zero for a
// zero t), so a window that starts at a resume excludes the bucket holding
// the spike that tripped the breaker.
func afterBucket(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	return t.Truncate(bucketWidth).Add(bucketWidth)
}

// sum adds the buckets covering [from, to].
func (b *Breaker) sum(from, to time.Time, names map[string]bool) (total, would, over, attributed uint64) {
	start := from.UnixNano() / int64(bucketWidth)
	end := to.UnixNano() / int64(bucketWidth)
	if end-start >= int64(ringSize) {
		start = end - int64(ringSize) + 1
	}
	for i := start; i <= end; i++ {
		bk := &b.ring[int(i%int64(ringSize))]
		if bk.epoch.Load() != i+1 {
			continue
		}
		total += bk.total.Load()
		would += bk.would.Load()
		over += bk.over.Load()
		if names != nil {
			bk.mu.Lock()
			for n, c := range bk.scenarios {
				if names[n] {
					attributed += c
				}
			}
			bk.mu.Unlock()
		}
	}
	return total, would, over, attributed
}

// enough reports whether there was enough traffic to judge by. Where nearly
// everybody is stopped, hardly a request counts any more, because nobody counts
// with more than maxPerClient. So those beyond that are traffic, too, if most of
// what counts is stopped, and as much of it as would trip the breaker at
// min_requests: a few attackers on a quiet site are no reason.
func (s BreakerSettings) enough(total, would, over uint64) bool {
	least := uint64(max(s.MinRequests, 1))
	return total >= least || total+over >= least && 2*would > total && float64(would) > s.MaxRate*float64(least)
}

// Rates computes the window and baseline rates at now.
func (b *Breaker) Rates() Rates {
	b.mu.Lock()
	s, fresh := b.settings, b.fresh
	b.mu.Unlock()
	return b.rates(b.now(), fresh, s)
}

// rates computes the rates at now. The window starts at the later of
// now-window and since, so a resume starts a fresh window instead of
// re-tripping on the spike it just cleared.
func (b *Breaker) rates(now, since time.Time, s BreakerSettings) Rates {
	var r Rates
	from := now.Add(-s.Window + bucketWidth)
	if since.After(from) {
		from = since
	}
	r.WindowTotal, r.WindowWould, r.over, _ = b.sum(from, now, nil)
	if r.WindowTotal > 0 {
		r.WindowRate = float64(r.WindowWould) / float64(r.WindowTotal)
	}
	// Baseline: the trailing 24 hours before the window, excluding periods
	// recorded while tripped.
	winStart := now.Add(-s.Window+bucketWidth).UnixNano() / int64(bucketWidth)
	end := winStart - 1
	start := end - int64(ringSize) + int64(s.Window/bucketWidth) + 1
	var total, would uint64
	active := 0
	for i := start; i <= end; i++ {
		bk := &b.ring[int(((i%int64(ringSize))+int64(ringSize))%int64(ringSize))]
		if bk.epoch.Load() != i+1 || bk.excluded.Load() {
			continue
		}
		t := bk.total.Load()
		if t > 0 {
			active++
		}
		total += t
		would += bk.would.Load()
	}
	r.BaselineTotal = total
	if total > 0 {
		r.BaselineRate = float64(would) / float64(total)
	}
	// At least an hour of traffic and min_requests before the baseline is
	// trusted.
	r.BaselineValid = active >= int(time.Hour/bucketWidth) && total >= uint64(max(s.MinRequests, 1))
	return r
}

// abnormal reports whether rate exceeds the thresholds scaled by f (1 for
// tripping, 0.5 for the post-update and recovery checks).
func abnormal(rate float64, r Rates, s BreakerSettings, f float64) (bool, string) {
	if rate > s.MaxRate*f {
		return true, fmt.Sprintf("%.1f%% of requests would be stopped, and the limit is %.1f%%", rate*100, s.MaxRate*f*100)
	}
	// The multiplier check applies only above max_rate / multiplier, so a
	// site with almost no enforcement does not trip on a handful of blocks.
	if r.BaselineValid && s.Multiplier >= 1 {
		m := max(1, s.Multiplier*f)
		if rate > m*r.BaselineRate && rate > s.MaxRate/s.Multiplier {
			return true, fmt.Sprintf("%.1f%% of requests would be stopped, more than %.1f times the 24 hour baseline of %.2f%%", rate*100, m, r.BaselineRate*100)
		}
	}
	return false, ""
}

// Evaluate checks the thresholds and trips or resumes. enforcing reports
// whether the configured mode enforces anything (canary or enforce); in
// shadow mode there is nothing to roll back, so the breaker never trips.
func (b *Breaker) Evaluate(enforcing bool) {
	now := b.now()
	b.mu.Lock()
	s := b.settings
	st := b.state
	fresh := b.fresh
	updates := append([]update(nil), b.updates...)
	b.mu.Unlock()
	if !s.Enabled {
		if st.Tripped {
			b.resume(now, "config", Rates{})
		}
		return
	}
	if st.Tripped {
		// Mark the bucket so the spike does not raise the baseline.
		b.slot(now).excluded.Store(true)
	}
	r := b.rates(now, fresh, s)
	minReq := uint64(max(s.MinRequests, 1))
	if !st.Tripped {
		if !enforcing {
			return
		}
		if s.enough(r.WindowTotal, r.WindowWould, r.over) {
			if bad, why := abnormal(r.WindowRate, r, s, 1); bad {
				b.trip(now, why+fmt.Sprintf(" (%d of %d in %s)", r.WindowWould, r.WindowTotal, s.Window), r)
				return
			}
		}
		for _, u := range updates {
			if now.Sub(u.at) > s.Window {
				continue
			}
			from := u.at
			if fresh.After(from) {
				from = fresh
			}
			total, would, over, attributed := b.sum(from, now, u.names)
			if !s.enough(total, would, over) || would == 0 {
				continue
			}
			share := float64(attributed) / float64(would)
			rate := float64(would) / float64(total)
			if share <= s.ScenarioShare {
				continue
			}
			if bad, why := abnormal(rate, r, s, 0.5); bad {
				b.trip(now, fmt.Sprintf("since the last update of %s, %s; %.0f%% of those are due to it", u.source, why, share*100), r)
				return
			}
		}
		return
	}
	// Tripped: recover only after the cooldown, when configured, and only
	// with enough traffic to show the rate is well below the thresholds
	// (hysteresis). A quiet period or a restart is not evidence of
	// recovery.
	if !s.AutoResume || now.Sub(st.TrippedAt) < s.Cooldown || r.WindowTotal < minReq {
		return
	}
	if bad, _ := abnormal(r.WindowRate, r, s, 0.5); bad {
		return
	}
	b.resume(now, "auto", r)
}

func (b *Breaker) trip(now time.Time, reason string, r Rates) {
	b.mu.Lock()
	if b.state.Tripped {
		b.mu.Unlock()
		return
	}
	b.state = State{Tripped: true, TrippedAt: now, Reason: reason}
	b.tripped.Store(true)
	cbs := append([](func(Event))(nil), b.onChange...)
	b.mu.Unlock()
	// Keep the spike (the whole window that tripped) out of the baseline,
	// so it does not weaken the multiplier check after a resume.
	b.mu.Lock()
	win := b.settings.Window
	b.mu.Unlock()
	for t := now.Add(-win + bucketWidth); !t.After(now); t = t.Add(bucketWidth) {
		idx := t.UnixNano() / int64(bucketWidth)
		bk := &b.ring[int(idx%int64(ringSize))]
		if bk.epoch.Load() == idx+1 {
			bk.excluded.Store(true)
		}
	}
	b.slot(now).excluded.Store(true)
	for _, f := range cbs {
		f(Event{Tripped: true, Reason: reason, Rates: r, Time: now})
	}
}

// Resume clears a trip by operator action. It returns false when the
// breaker was not tripped.
func (b *Breaker) Resume() bool { return b.resume(b.now(), "operator", Rates{}) }

func (b *Breaker) resume(now time.Time, by string, r Rates) bool {
	b.mu.Lock()
	if !b.state.Tripped {
		b.mu.Unlock()
		return false
	}
	reason := b.state.Reason
	b.state = State{ResumedAt: now, ResumedBy: by}
	b.fresh = afterBucket(now)
	b.tripped.Store(false)
	// Updates seen before the resume no longer count, and all clients have
	// their share again.
	b.updates = nil
	b.live.forget()
	cbs := append([](func(Event))(nil), b.onChange...)
	b.mu.Unlock()
	for _, f := range cbs {
		f(Event{Tripped: false, Reason: reason, Rates: r, Time: now, By: by})
	}
	return true
}
