package proxy

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// DecisionRecord is an active decision about a client key, as the
// pipeline sees it.
type DecisionRecord struct {
	ID  int64
	Key scoring.Key
	// Address limits a decision on a correlation key to one address, or one
	// public IPv6 /64.
	Address  netip.Addr
	Action   ActionKind
	Reason   string
	Scenario string
	Origin   string // decoy | scenario | scoring | feed | manual | collab
	Expires  time.Time
	// Shadow decisions are reported but never enforced.
	Shadow bool
	// EnforceInShadow marks explicit manual decisions that are enforced in
	// shadow mode, during forced shadow and for allowlisted clients.
	EnforceInShadow bool
	// Always is the strongest enforce_in_shadow decision, when this one is
	// stronger but lacks the flag and so may be waived.
	Always *DecisionRecord
}

func (r *DecisionRecord) action() Action {
	return Action{Kind: r.Action, Reason: r.Reason, Scenario: r.Scenario, EnforceInShadow: r.EnforceInShadow, Manual: r.Origin == decision.OriginManual, decisionID: r.ID}
}

// DecisionBackend stores decisions and answers lookups on the hot path.
type DecisionBackend interface {
	Put(d DecisionRecord)
	// Lookup returns the decision that applies to a client, leaving out
	// those that match skip.
	Lookup(c identity.Client, session string, now time.Time, skip decision.Skip) (DecisionRecord, bool)
}

// StoreBackend adapts the decision store to the pipeline.
type StoreBackend struct {
	Store *decision.Store
}

// NewMemoryDecisions returns a backend over an in-memory store (embedded
// mode and tests).
func NewMemoryDecisions(max int) *StoreBackend {
	return &StoreBackend{Store: decision.NewStore(decision.Options{MaxDecisions: max})}
}

// ScopeOf maps a scoring key kind to a decision scope.
func ScopeOf(k scoring.KeyKind) (decision.Scope, bool) {
	switch k {
	case scoring.KeyIP:
		return decision.ScopeIP, true
	case scoring.KeyCorrelation:
		return decision.ScopeCorrelation, true
	case scoring.KeySession:
		return decision.ScopeSession, true
	case scoring.KeyJA4:
		return decision.ScopeJA4, true
	case scoring.KeyASN:
		return decision.ScopeASN, true
	case scoring.KeyPrefix:
		return decision.ScopeCIDR, true
	}
	return "", false
}

// KeyOf maps a decision scope and value back to a scoring key.
func KeyOf(s decision.Scope, v string) scoring.Key {
	switch s {
	case decision.ScopeIP:
		return scoring.Key{Kind: scoring.KeyIP, Val: v}
	case decision.ScopeCorrelation:
		return scoring.Key{Kind: scoring.KeyCorrelation, Val: v}
	case decision.ScopeSession:
		return scoring.Key{Kind: scoring.KeySession, Val: v}
	case decision.ScopeJA4:
		return scoring.Key{Kind: scoring.KeyJA4, Val: v}
	case decision.ScopeASN:
		return scoring.Key{Kind: scoring.KeyASN, Val: v}
	}
	return scoring.Key{Kind: scoring.KeyPrefix, Val: v}
}

// Put adds or extends a decision.
func (b *StoreBackend) Put(r DecisionRecord) {
	scope, ok := ScopeOf(r.Key.Kind)
	if !ok || r.Key.Val == "" || r.Action < ActionLog || r.Action > ActionBlock {
		return
	}
	now := time.Now()
	if !r.Expires.After(now) {
		return
	}
	value := r.Key.Val
	if r.Address.IsValid() && scope == decision.ScopeCorrelation {
		scope, value = decision.ScopeClient, decision.ClientValue(r.Address, value)
	}
	_, _ = b.Store.Add(context.Background(), decision.Decision{
		Scope: scope, Value: value, Action: r.Action.String(), Scenario: r.Scenario, Reason: r.Reason,
		Origin: r.Origin, Shadow: r.Shadow, EnforceInShadow: r.EnforceInShadow, CreatedAt: now, ExpiresAt: r.Expires,
	})
}

// Lookup implements DecisionBackend.
func (b *StoreBackend) Lookup(c identity.Client, session string, now time.Time, skip decision.Skip) (DecisionRecord, bool) {
	d, always, ok := b.Store.Match(c, session, now, skip)
	if !ok {
		return DecisionRecord{}, false
	}
	rec := recordOf(d)
	if always != nil {
		r := recordOf(*always)
		rec.Always = &r
	}
	return rec, true
}

func recordOf(d decision.Decision) DecisionRecord {
	kind, _ := ParseActionKind(d.Action)
	key, at := KeyOf(d.Scope, d.Value), netip.Addr{}
	if host, k, ok := decision.SplitClient(d.Value); ok && d.Scope == decision.ScopeClient {
		key, at = scoring.Key{Kind: scoring.KeyCorrelation, Val: k}, host.Addr()
	}
	return DecisionRecord{ID: d.ID, Key: key, Address: at, Action: kind, Reason: d.Reason, Scenario: d.Scenario,
		Origin: d.Origin, Expires: d.ExpiresAt, Shadow: d.Shadow, EnforceInShadow: d.EnforceInShadow}
}

// partKey is in place of the correlation key where a decision is only for some
// of the requests of an address: see identity.Client.Part.
func partKey(part string) scoring.Key {
	return scoring.Key{Kind: scoring.KeyCorrelation, Val: part}
}

// partOf returns the partKey among the keys, if there is one.
func partOf(keys []scoring.Key) (scoring.Key, bool) {
	i := slices.IndexFunc(keys, func(k scoring.Key) bool {
		return k == partKey(identity.Embedded) || k == partKey(identity.Pictures)
	})
	if i < 0 {
		return scoring.Key{}, false
	}
	return keys[i], true
}

// ClientKeys returns the decision keys for a client: IP, correlation key,
// session and prefix.
func ClientKeys(c identity.Client, session string) []scoring.Key {
	keys := make([]scoring.Key, 0, 4)
	if c.IP.IsValid() {
		keys = append(keys, scoring.Key{Kind: scoring.KeyIP, Val: c.IP.String()})
	}
	switch {
	case c.Part() != "":
		keys = append(keys, partKey(c.Part()))
	case c.CorrelationKey != "" && !c.CommonKey:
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
