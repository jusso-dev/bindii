package scoring

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// Weights are the points each detector contributes at full strength.
type Weights struct {
	ProbeMutateRetry float64
	PayloadMutation  float64
	ErrorFeedback    float64
	Enumeration      float64
	MachineCadence   float64
	DecoyHit         float64
	// CrossIP is the share (0..1) of a correlation key's behaviour score
	// added to each request using that key from a different IP.
	CrossIP float64
}

// Thresholds map scores to actions.
type Thresholds struct {
	Challenge, Tarpit, Block float64
}

// Settings configure the engine. They are reloadable through Apply.
type Settings struct {
	Enabled    bool
	Keys       []KeyKind
	Weights    Weights
	Thresholds Thresholds
	// SharedIPSessions and SharedIPUserAgents mark an IP as shared (NAT,
	// CGNAT, corporate egress) when it carries at least this many distinct
	// sessions or user agents in the short window.
	SharedIPSessions   int
	SharedIPUserAgents int
	// IPOnlyCap is the maximum score an IP-only signal may contribute for
	// a shared IP without corroboration from session or correlation keys.
	IPOnlyCap float64
}

// DefaultSettings match the documented configuration defaults.
func DefaultSettings() Settings {
	return Settings{
		Enabled: true,
		Keys:    []KeyKind{KeyIP, KeyCorrelation, KeySession, KeyPrefix},
		Weights: Weights{
			ProbeMutateRetry: 25, PayloadMutation: 20, ErrorFeedback: 20,
			Enumeration: 20, MachineCadence: 15, DecoyHit: 60, CrossIP: 0.5,
		},
		Thresholds:         Thresholds{Challenge: 40, Tarpit: 60, Block: 80},
		SharedIPSessions:   5,
		SharedIPUserAgents: 5,
		// Mixed-user IPs can be challenged or tarpitted but never blocked
		// on IP-only evidence.
		IPOnlyCap: 79,
	}
}

// Stats are engine counters for metrics.
type Stats struct {
	Observed uint64
	Dropped  uint64
	LastDrop time.Time // zero if none was dropped
	Scored   uint64
	Store    StoreStats
}

// Engine scores requests against the state store and records completed
// requests asynchronously.
type Engine struct {
	store    *MemStore
	settings atomic.Pointer[Settings]
	log      *slog.Logger
	queue    chan Event
	observed atomic.Uint64
	dropped  atomic.Uint64
	lastDrop atomic.Int64 // Unix nanoseconds
	scored   atomic.Uint64
	now      func() time.Time

	// sessionSecret derives the daily session salt; it never leaves the
	// process.
	sessionMu     sync.Mutex
	sessionSecret []byte
	saltPeriod    int64
	sessionSalt   []byte

	// established remembers session keys that drew a successful response.
	established *sessionSet

	// epoch anchors a monotonic clock: window arithmetic uses durations
	// measured from it, so wall clock steps cannot corrupt buckets.
	epoch     time.Time
	epochWall int64

	stop chan struct{}
	wg   sync.WaitGroup
	once sync.Once
}

// Options configure NewEngine.
type Options struct {
	Store     StoreOptions
	QueueSize int
	Workers   int
	Log       *slog.Logger
	// SessionSalt hashes session cookies and bearer tokens. Use the
	// deployment's rotating salt so raw tokens are never stored.
	SessionSalt []byte
}

// NewEngine creates an engine and starts its observation workers.
func NewEngine(s Settings, o Options) *Engine {
	if o.QueueSize <= 0 {
		o.QueueSize = 8192
	}
	// One worker keeps every key's events in arrival order (a store
	// update costs well under a microsecond, so one goroutine sustains
	// millions of events per second).
	if o.Workers <= 0 {
		o.Workers = 1
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	e := &Engine{
		store:         NewStore(o.Store),
		log:           o.Log.With("component", "scoring"),
		queue:         make(chan Event, o.QueueSize),
		now:           time.Now,
		sessionSecret: append([]byte(nil), o.SessionSalt...),
		stop:          make(chan struct{}),
	}
	e.established = newSessionSet(e.store.Capacity())
	e.epoch = time.Now()
	e.epochWall = e.epoch.UnixNano()
	e.store.now = e.monoNow
	e.Apply(s)
	for i := 0; i < o.Workers; i++ {
		e.wg.Add(1)
		go e.worker()
	}
	e.wg.Add(1)
	go e.sweeper()
	return e
}

// Apply swaps in new settings.
func (e *Engine) Apply(s Settings) {
	cp := s
	cp.Keys = append([]KeyKind(nil), s.Keys...)
	e.settings.Store(&cp)
}

// Settings returns the current settings.
func (e *Engine) Settings() Settings { return *e.settings.Load() }

// Store exposes the state store.
func (e *Engine) Store() *MemStore { return e.store }

// Stats returns counters.
func (e *Engine) Stats() Stats {
	st := Stats{Observed: e.observed.Load(), Dropped: e.dropped.Load(), Scored: e.scored.Load(), Store: e.store.Stats()}
	if at := e.lastDrop.Load(); at != 0 {
		st.LastDrop = time.Unix(0, at)
	}
	return st
}

// Close stops the workers after draining queued events.
func (e *Engine) Close(ctx context.Context) error {
	e.once.Do(func() { close(e.stop) })
	done := make(chan struct{})
	go func() { e.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Enqueue records a completed request asynchronously. It never blocks:
// when the queue is full the event is dropped and counted, so overload
// degrades to less scoring rather than added latency.
func (e *Engine) Enqueue(ev Event) {
	select {
	case e.queue <- ev:
	default:
		e.dropped.Add(1)
		e.lastDrop.Store(time.Now().UnixNano())
	}
}

// mono converts t to a monotonic timestamp: the engine's start time plus
// the monotonic duration since then. Times without a monotonic reading
// (tests, replays) fall back to wall time.
func (e *Engine) mono(t time.Time) time.Time {
	return time.Unix(0, e.epochWall+int64(t.Sub(e.epoch)))
}

func (e *Engine) monoNow() time.Time { return e.mono(e.now()) }

// ObserveSync records an event on the calling goroutine (tests, replay).
func (e *Engine) ObserveSync(ev Event) {
	ev.Time = e.mono(ev.Time)
	if ev.SessionKey != "" {
		if e.established.has(ev.SessionKey) {
			ev.SessionEstablished = true
		} else if ev.Status >= 200 && ev.Status < 300 && !ev.ByBindii {
			// 2xx only: apps commonly answer an invalid session with a
			// redirect to the login page.
			e.established.add(ev.SessionKey)
			ev.SessionEstablished = true
		}
	}
	e.store.Observe(&ev, e.keysFor(&ev, e.settings.Load()))
	e.observed.Add(1)
}

func (e *Engine) worker() {
	defer e.wg.Done()
	for {
		select {
		case ev := <-e.queue:
			e.ObserveSync(ev)
		case <-e.stop:
			for {
				select {
				case ev := <-e.queue:
					e.ObserveSync(ev)
				default:
					return
				}
			}
		}
	}
}

func (e *Engine) sweeper() {
	defer e.wg.Done()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			e.store.Sweep(e.monoNow())
		case <-e.stop:
			return
		}
	}
}

// keysFor returns the store keys an event is tracked under, in KeyKind
// order.
func (e *Engine) keysFor(ev *Event, s *Settings) []Key {
	keys := make([]Key, 0, len(s.Keys))
	for _, k := range s.Keys {
		var v string
		switch k {
		case KeyIP:
			v = ev.HostName() // an IPv6 host may use another address each time
		case KeyJA4:
			v = ev.Client.JA4
		case KeyCorrelation:
			v = ev.Client.CorrelationKey
		case KeySession:
			if v = ev.SessionKey; v != "" && ev.Client.Embedded {
				v += "|" + identity.Embedded // the user of the session does not know of it
			}
		case KeyPrefix:
			if ev.Client.Prefix.IsValid() {
				v = ev.Client.Prefix.String()
			}
		case KeyASN:
			if ev.Client.ASN != 0 {
				v = strconv.FormatUint(uint64(ev.Client.ASN), 10)
			}
		}
		if v != "" {
			keys = append(keys, Key{Kind: k, Val: v})
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Kind < keys[j].Kind })
	return keys
}

// maxKinds bounds the keys scored per request (one per KeyKind).
const maxKinds = 8

var summaryPool = sync.Pool{New: func() any { return new([maxKinds]Summary) }}

type detector struct {
	name   string
	fn     func(*Summary, *Event) (float64, string)
	weight func(Weights) float64
	// singleActor marks detectors that only make sense for a key that
	// represents one client. On aggregate keys (a /24, an ASN, or a
	// fingerprint shared by several sessions) requests from many people
	// interleave, so cadence and enumeration would measure the crowd.
	singleActor bool
}

var detectors = []detector{
	{DetProbeMutateRetry, ProbeMutateRetry, func(w Weights) float64 { return w.ProbeMutateRetry }, false},
	{DetPayloadMutation, PayloadMutation, func(w Weights) float64 { return w.PayloadMutation }, false},
	{DetErrorFeedback, ErrorFeedback, func(w Weights) float64 { return w.ErrorFeedback }, false},
	{DetEnumeration, Enumeration, func(w Weights) float64 { return w.Enumeration }, true},
	{DetMachineCadence, MachineCadence, func(w Weights) float64 { return w.MachineCadence }, true},
	{DetDecoyHit, DecoyHit, func(w Weights) float64 { return w.DecoyHit }, false},
}

// aggregate reports whether a key mixes several clients.
func aggregate(s *Summary, ev *Event, shared *Settings) bool {
	switch s.Key.Kind {
	case KeyPrefix, KeyASN, KeyJA4:
		return true
	case KeyCorrelation:
		// A correlation key is a crowd when the identity layer flags it
		// common (many distinct IPs) or when several established sessions
		// use it (a managed fleet behind one egress). Unvalidated tokens
		// never count, so a token-rotating agent stays an actor.
		return ev.Client.CommonKey || s.DistinctSess >= shared.SharedIPSessions || sharedWithOthers(s)
	case KeyIP:
		return ipIsShared(s, shared)
	}
	return false
}

// sharedWithOthers reports a fingerprint that is in use at addresses which
// did nothing wrong: at least two, and more than those that did.
func sharedWithOthers(s *Summary) bool {
	others := s.DistinctIPs - s.DistinctBadIPs
	return others >= 2 && others > s.DistinctBadIPs
}

// ipIsShared reports a mixed-user IP. Both signals count only traffic from
// established sessions, because a single client controls its tokens and
// User-Agent header.
func ipIsShared(s *Summary, set *Settings) bool {
	return s.DistinctSess >= set.SharedIPSessions || s.DistinctEstUAs >= set.SharedIPUserAgents
}

// keyScore runs every detector over one summary. Decoy history is only
// counted on actor keys: on an aggregate key it would tar every client in
// the range with one client's decoy hit. The current request's own decoy
// flag is scored separately.
func keyScore(s *Summary, ev *Event, w Weights, set *Settings) (float64, []Reason) {
	var total float64
	var reasons []Reason
	agg := aggregate(s, ev, set)
	for _, d := range detectors {
		if agg && (d.singleActor || d.name == DetDecoyHit) {
			continue
		}
		if d.name == DetDecoyHit {
			// History only; the current event's flag is handled in Score.
			if s.ShortDecoy == 0 {
				continue
			}
			pts := d.weight(w)
			total += pts
			reasons = append(reasons, Reason{Detector: d.name, Contribution: round1(pts), KeyKind: s.Key.Kind.String(), Detail: fmt.Sprintf("%d decoy hits in the last minute", s.ShortDecoy)})
			continue
		}
		v, detail := d.fn(s, ev)
		if v <= 0 {
			continue
		}
		pts := v * d.weight(w)
		total += pts
		reasons = append(reasons, Reason{Detector: d.name, Contribution: round1(pts), KeyKind: s.Key.Kind.String(), Detail: detail})
	}
	return math.Min(total, 100), reasons
}

func round1(x float64) float64 { return math.Round(x*10) / 10 }

// contextShare bounds how much an aggregate key (prefix, ASN, JA4, common
// correlation key) can add on top of the client's own score.
const contextShare = 0.25

// Score evaluates the current request against the state of each of its
// keys. The request itself is recorded later (asynchronously), so the
// score reflects behaviour up to the previous request plus the current
// event's direct signals (decoy hits).
//
// The score is a corroborated combination, not a maximum across keys:
//   - Actor keys (session, a correlation key that is neither common nor
//     used by several established sessions, and an IP that is not shared)
//     describe one client and set the base score.
//   - A shared IP (NAT, CGNAT, corporate egress) is an aggregate key: its
//     score counts only up to ip_only_cap unless an actor key corroborates.
//   - Aggregate keys (prefix, ASN, JA4, crowd correlation keys) never set
//     the score on their own. They add at most
//     a quarter of their score, and only when an actor key already scores,
//     so one attacker cannot raise every user in a /24.
//   - A fingerprint is no proof of identity. If the address had no part in
//     what its correlation key scores for, the score stays below the threshold
//     for a tarpit, so that a visitor with the same browser can pass a
//     challenge.
//   - A decoy hit on the current request always scores in full.
func (e *Engine) Score(ev *Event) Result {
	s := e.settings.Load()
	if !s.Enabled {
		return Result{}
	}
	e.scored.Add(1)
	now := e.mono(ev.Time)
	var actor, shared, context Result
	var corrSummary *Summary
	tookPart := true // unless the address is tracked and has done nothing
	own := 0.0       // the best score of a key other than the fingerprint and context

	sums := summaryPool.Get().(*[maxKinds]Summary)
	defer summaryPool.Put(sums)
	for i, k := range e.keysFor(ev, s) {
		if i >= maxKinds {
			break
		}
		sum := &sums[i]
		if !e.store.GetInto(k, now, sum) {
			*sum = Summary{Key: k}
		}
		score, reasons := keyScore(sum, ev, s.Weights, s)
		switch k.Kind {
		case KeyIP:
			tookPart = ev.Decoy || sum.ShortRejected > 0 || sum.ShortDecoy > 0
		case KeyCorrelation:
			corrSummary = sum
		}
		r := Result{Score: score, Reasons: reasons, TopKey: k}
		switch {
		case k.Kind == KeyIP && ipIsShared(sum, s):
			if score > shared.Score {
				shared = r
			}
			own = max(own, math.Min(score, s.IPOnlyCap))
		case aggregate(sum, ev, s):
			// Alone in it, the client would be its own corroboration.
			if score > context.Score && sum.DistinctBadIPs >= 2 {
				context = r
			}
		default:
			if score > actor.Score {
				actor = r
			}
			if k.Kind != KeyCorrelation {
				own = max(own, score)
			}
		}
	}

	best := actor
	// The context bonus applies to the actor score alone, never on top of
	// a capped shared-IP score.
	if actor.Score > 0 && context.Score > 0 {
		bonus := context.Score * contextShare
		best.Score = math.Min(best.Score+bonus, 100)
		best.Reasons = append(best.Reasons, Reason{Detector: "context", Contribution: round1(bonus), KeyKind: context.TopKey.Kind.String(),
			Detail: "related " + context.TopKey.Kind.String() + " also scores"})
	}
	if shared.Score > 0 {
		capped := math.Min(shared.Score, s.IPOnlyCap)
		if capped < shared.Score {
			shared.Reasons = append(shared.Reasons, Reason{Detector: "shared_ip_safeguard", KeyKind: "ip",
				Detail: "IP shared by many sessions or user agents; capped without corroboration"})
		}
		if capped > best.Score {
			best = Result{Score: capped, Reasons: shared.Reasons, TopKey: shared.TopKey}
		} else if shared.Score > best.Score {
			best.Reasons = append(best.Reasons, Reason{Detector: "shared_ip_safeguard", KeyKind: "ip",
				Detail: "IP shared by many sessions or user agents; capped without corroboration"})
		}
	}

	if ev.Decoy && s.Weights.DecoyHit > 0 {
		best.Score = math.Min(best.Score+s.Weights.DecoyHit, 100)
		best.Reasons = append(best.Reasons, Reason{Detector: DetDecoyHit, Contribution: round1(s.Weights.DecoyHit), KeyKind: "request", Detail: "decoy route requested"})
	}

	// Cross-IP correlation: a non-common correlation key that is behaving
	// badly across several IPs lends part of its score to each of them.
	if corrSummary != nil && !ev.Client.CommonKey && !sharedWithOthers(corrSummary) && corrSummary.DistinctIPs >= 2 && s.Weights.CrossIP > 0 && best.TopKey.Kind != KeyCorrelation {
		cs, _ := keyScore(corrSummary, ev, s.Weights, s)
		bonus := cs * s.Weights.CrossIP * ramp(float64(corrSummary.DistinctIPs), 1, 5)
		if bonus >= 1 {
			best.Score = math.Min(best.Score+bonus, 100)
			best.Reasons = append(best.Reasons, Reason{Detector: DetCrossIP, Contribution: round1(bonus), KeyKind: "correlation",
				Detail: strconv.Itoa(corrSummary.DistinctIPs) + " IPs share this fingerprint"})
		}
	}
	if limit := s.Thresholds.Tarpit - 0.1; !tookPart && own <= limit && best.Score > limit && limit > 0 {
		best.Score = limit
		best.Reasons = append(best.Reasons, Reason{Detector: "shared_fingerprint_safeguard", KeyKind: "correlation",
			Detail: "other addresses with this fingerprint did this; capped below a tarpit"})
	}
	best.Score = round1(best.Score)
	return best
}

// Action maps a score to an action name using the thresholds.
func (e *Engine) Action(score float64) string {
	t := e.settings.Load().Thresholds
	switch {
	case score >= t.Block:
		return "block"
	case score >= t.Tarpit:
		return "tarpit"
	case score >= t.Challenge:
		return "challenge"
	}
	return "allow"
}

// SessionKey hashes a session token with the daily session salt (derived
// from the session secret and the current day). Raw tokens are never
// stored, and keys from different days cannot be linked.
func (e *Engine) SessionKey(token string) string {
	if token == "" {
		return ""
	}
	e.sessionMu.Lock()
	period := e.now().Unix() / 86400
	if e.sessionSalt == nil || period != e.saltPeriod {
		m := hmac.New(sha256.New, e.sessionSecret)
		m.Write([]byte("bindii-session|" + strconv.FormatInt(period, 10)))
		e.sessionSalt, e.saltPeriod = m.Sum(nil), period
	}
	salt := e.sessionSalt
	e.sessionMu.Unlock()
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(token))
	return hex.EncodeToString(m.Sum(nil)[:12])
}

// SetSessionSecret replaces the secret the daily session salt is derived
// from.
func (e *Engine) SetSessionSecret(secret []byte) {
	e.sessionMu.Lock()
	e.sessionSecret = append([]byte(nil), secret...)
	e.sessionSalt = nil
	e.sessionMu.Unlock()
}

// sessionSet is a bounded set of established session keys.
type sessionSet struct {
	mu  sync.Mutex
	cur map[string]struct{}
	old map[string]struct{}
	max int
}

func newSessionSet(max int) *sessionSet {
	if max <= 0 {
		max = 200000
	}
	return &sessionSet{cur: map[string]struct{}{}, old: map[string]struct{}{}, max: max}
}

func (s *sessionSet) has(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.cur[k]; ok {
		return true
	}
	if _, ok := s.old[k]; ok {
		s.cur[k] = struct{}{}
		return true
	}
	return false
}

// add records k; when the current generation is full it becomes the old
// one, so memory stays bounded at two generations.
func (s *sessionSet) add(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cur) >= s.max {
		s.old, s.cur = s.cur, map[string]struct{}{}
	}
	s.cur[k] = struct{}{}
}
