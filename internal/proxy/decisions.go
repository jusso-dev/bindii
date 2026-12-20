package proxy

import (
	"context"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// DecisionRecord is an active decision about a client key.
type DecisionRecord struct {
	Key      scoring.Key
	Action   ActionKind
	Reason   string
	Scenario string
	Origin   string // decoy | scenario | scoring | feed | manual
	Expires  time.Time
	// Shadow decisions were created in shadow mode: they are reported but
	// never enforced.
	Shadow bool
	// EnforceInShadow marks explicit manual decisions that are enforced in
	// shadow mode, during forced shadow and for allowlisted clients.
	EnforceInShadow bool
}

// DecisionBackend stores decisions and answers lookups on the hot path.
// The local in-memory backend below is used until the persistent decision
// store (issue #8) replaces it.
type DecisionBackend interface {
	Put(d DecisionRecord)
	Lookup(c identity.Client, session string, now time.Time) (DecisionRecord, bool)
}

// LocalDecisions is a bounded in-memory decision map.
type LocalDecisions struct {
	mu  sync.RWMutex
	m   map[scoring.Key]DecisionRecord
	max int
}

// NewLocalDecisions returns a store holding at most max decisions.
func NewLocalDecisions(max int) *LocalDecisions {
	if max <= 0 {
		max = 200000
	}
	return &LocalDecisions{m: map[scoring.Key]DecisionRecord{}, max: max}
}

// Put adds or extends a decision. A stronger or later decision for the same
// key replaces a weaker or earlier one.
func (l *LocalDecisions) Put(d DecisionRecord) {
	if d.Key.Val == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if cur, ok := l.m[d.Key]; ok {
		// An enforcing decision is never downgraded to shadow by a later
		// shadow one, and a shadow decision is upgraded by an enforcing one.
		if !cur.Shadow && d.Shadow {
			return
		}
		if cur.Shadow == d.Shadow && cur.Action > d.Action && cur.Expires.After(d.Expires) {
			return
		}
		if cur.Shadow == d.Shadow && cur.Action > d.Action {
			d.Action, d.Reason, d.Scenario = cur.Action, cur.Reason, cur.Scenario
		}
		if cur.Expires.After(d.Expires) {
			d.Expires = cur.Expires
		}
	} else if len(l.m) >= l.max {
		l.evictLocked()
	}
	l.m[d.Key] = d
}

// evictLocked removes the decision closest to expiry among a small random
// sample (Go map iteration order is randomised), so eviction costs O(1)
// rather than a full scan while holding the lock.
func (l *LocalDecisions) evictLocked() {
	var victim scoring.Key
	var vd DecisionRecord
	n := 0
	for k, d := range l.m {
		// Prefer evicting shadow decisions, then the soonest to expire.
		if n == 0 || (d.Shadow && !vd.Shadow) || (d.Shadow == vd.Shadow && d.Expires.Before(vd.Expires)) {
			victim, vd = k, d
		}
		n++
		if n >= 16 {
			break
		}
	}
	delete(l.m, victim)
}

// Lookup returns the strongest active decision for any of the client's
// keys.
func (l *LocalDecisions) Lookup(c identity.Client, session string, now time.Time) (DecisionRecord, bool) {
	keys := ClientKeys(c, session)
	l.mu.RLock()
	defer l.mu.RUnlock()
	var best DecisionRecord
	found := false
	for _, k := range keys {
		d, ok := l.m[k]
		if !ok || !d.Expires.After(now) {
			continue
		}
		// Enforcing decisions always outrank shadow ones; within each
		// group the strongest action wins.
		if !found || (best.Shadow && !d.Shadow) || (best.Shadow == d.Shadow && d.Action > best.Action) {
			best, found = d, true
		}
	}
	return best, found
}

// Sweep removes expired decisions.
func (l *LocalDecisions) Sweep(now time.Time) {
	l.mu.Lock()
	for k, d := range l.m {
		if !d.Expires.After(now) {
			delete(l.m, k)
		}
	}
	l.mu.Unlock()
}

// Run sweeps every minute until ctx is cancelled.
func (l *LocalDecisions) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			l.Sweep(now)
		}
	}
}

// Len returns the number of stored decisions.
func (l *LocalDecisions) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.m)
}

// ClientKeys returns the decision keys for a client: IP, correlation key,
// session and prefix.
func ClientKeys(c identity.Client, session string) []scoring.Key {
	keys := make([]scoring.Key, 0, 4)
	if c.IP.IsValid() {
		keys = append(keys, scoring.Key{Kind: scoring.KeyIP, Val: c.IP.String()})
	}
	if c.CorrelationKey != "" && !c.CommonKey {
		keys = append(keys, scoring.Key{Kind: scoring.KeyCorrelation, Val: c.CorrelationKey})
	}
	if session != "" {
		keys = append(keys, scoring.Key{Kind: scoring.KeySession, Val: session})
	}
	if c.Prefix.IsValid() {
		keys = append(keys, scoring.Key{Kind: scoring.KeyPrefix, Val: c.Prefix.String()})
	}
	return keys
}

// anyCorrelation returns some stored correlation key (tests).
func (l *LocalDecisions) anyCorrelation() string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for k := range l.m {
		if k.Kind == scoring.KeyCorrelation {
			return k.Val
		}
	}
	return ""
}
