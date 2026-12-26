// Package decision implements the decision store and the local Decision
// API. Detections become decisions; the built-in L7 action engine and
// external bouncers enforce them.
package decision

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// Scope is what a decision applies to.
type Scope string

// Scopes.
const (
	ScopeIP          Scope = "ip"
	ScopeCIDR        Scope = "cidr"
	ScopeCorrelation Scope = "correlation"
	ScopeSession     Scope = "session"
	ScopeJA4         Scope = "ja4"
	ScopeASN         Scope = "asn"
	// ScopeClient is a correlation key at one address, or one public IPv6
	// /64 (see ClientValue): not everyone at the address, nor everyone with
	// the fingerprint.
	ScopeClient Scope = "client"
)

// AllScopes lists every scope.
var AllScopes = []Scope{ScopeIP, ScopeCIDR, ScopeCorrelation, ScopeSession, ScopeJA4, ScopeASN, ScopeClient}

// Actions, weakest first.
const (
	ActionLog       = "log"
	ActionChallenge = "challenge"
	ActionTarpit    = "tarpit"
	ActionBlock     = "block"
)

// Origins.
const (
	OriginScoring  = "scoring"
	OriginScenario = "scenario"
	OriginDecoy    = "decoy"
	OriginFeed     = "feed"
	OriginManual   = "manual"
	OriginCollab   = "collab"
)

// ActionRank orders actions: log < challenge < tarpit < block. Unknown
// actions rank zero.
func ActionRank(a string) int {
	switch a {
	case ActionLog:
		return 1
	case ActionChallenge:
		return 2
	case ActionTarpit:
		return 3
	case ActionBlock:
		return 4
	}
	return 0
}

// Decision is an active decision about a client.
type Decision struct {
	ID       int64  `json:"id"`
	Scope    Scope  `json:"scope"`
	Value    string `json:"value"`
	Action   string `json:"action"`
	Scenario string `json:"scenario,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Origin   string `json:"origin"`
	// Shadow decisions are recorded but never enforced (shadow mode, forced
	// shadow, or clients outside a canary).
	Shadow bool `json:"shadow"`
	// EnforceInShadow marks explicit manual decisions that are enforced in
	// shadow mode, during forced shadow and for allowlisted clients.
	EnforceInShadow bool `json:"enforce_in_shadow,omitempty"`
	// Exempt decisions cover an allowlisted client or network. They stay
	// in force at L7 (where the rollout gate skips allowlisted clients
	// request by request) but are withheld from bouncers, which cannot
	// consult the allowlist. Recomputed whenever the allowlist changes.
	Exempt bool `json:"exempt,omitempty"`
	// Except lists allowlisted networks inside a CIDR decision. Bouncers
	// block the CIDR minus these networks, so a network block still
	// applies at L3/L4 to everyone but the allowlisted hosts.
	Except    []string  `json:"except,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Narrowest allowed CIDR lengths.
const (
	MinManualBitsV4 = 8
	MinManualBitsV6 = 16
	MinAutoBitsV4   = 16
	MinAutoBitsV6   = 32
)

// Limits on decision fields.
const (
	MaxValue    = 512
	MaxScenario = 128
	MaxReason   = 256
	MaxDuration = 365 * 24 * time.Hour
)

// ClientValue returns the value of a ScopeClient decision.
func ClientValue(a netip.Addr, correlationKey string) string {
	return hostName(identity.HostNet(a)) + "|" + correlationKey
}

// SplitClient returns the address, or IPv6 /64, and the correlation key of a
// ScopeClient value.
func SplitClient(value string) (host netip.Prefix, correlationKey string, ok bool) {
	at, key, _ := strings.Cut(strings.TrimSpace(value), "|")
	if key == "" || len(value) > MaxValue || strings.ContainsAny(key, "\r\n\x00") {
		return netip.Prefix{}, "", false
	}
	p, err := netip.ParsePrefix(at)
	if err != nil {
		a, err := netip.ParseAddr(at)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, "", false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	// Whatever part of a host's network was given, the decision is for the host.
	host = identity.HostNet(p.Addr())
	return host, key, p.Bits() >= host.Bits()
}

func hostName(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// Normalise validates d and canonicalises its value (IPs unmapped,
// prefixes masked, ASNs without an AS prefix).
func Normalise(d *Decision) error {
	switch d.Scope {
	case ScopeIP:
		a, err := netip.ParseAddr(strings.TrimSpace(d.Value))
		if err != nil || a.Zone() != "" {
			return fmt.Errorf("invalid ip %q", d.Value)
		}
		d.Value = a.Unmap().String()
	case ScopeCIDR:
		p, err := netip.ParsePrefix(strings.TrimSpace(d.Value))
		if err != nil || p.Addr().Zone() != "" {
			return fmt.Errorf("invalid cidr %q", d.Value)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return fmt.Errorf("invalid cidr %q: an IPv4-mapped prefix must be at least /96", d.Value)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if !p.IsValid() {
			return fmt.Errorf("invalid cidr %q", d.Value)
		}
		// Broad prefixes would block huge populations at L7. Manual
		// decisions may go to /8 (IPv4) or /16 (IPv6); automatic ones
		// (scenarios, feeds) to /16 and /32, matching the bouncers' limit.
		minV4, minV6 := MinAutoBitsV4, MinAutoBitsV6
		if d.Origin == OriginManual {
			minV4, minV6 = MinManualBitsV4, MinManualBitsV6
		}
		if (p.Addr().Is4() && p.Bits() < minV4) || (p.Addr().Is6() && p.Bits() < minV6) {
			return fmt.Errorf("cidr %s is too broad (at least /%d for IPv4 and /%d for IPv6)", p, minV4, minV6)
		}
		d.Value = p.String()
	case ScopeASN:
		v := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(d.Value)), "AS")
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("invalid asn %q", d.Value)
		}
		d.Value = strconv.FormatUint(n, 10)
	case ScopeClient:
		host, key, ok := SplitClient(d.Value)
		if !ok {
			return fmt.Errorf("invalid client %q: want an address, \"|\" and a correlation key", d.Value)
		}
		d.Value = hostName(host) + "|" + key
	case ScopeCorrelation, ScopeSession, ScopeJA4:
		if d.Value == "" || len(d.Value) > MaxValue || strings.ContainsAny(d.Value, "\r\n\x00") {
			return fmt.Errorf("invalid %s value", d.Scope)
		}
	default:
		return fmt.Errorf("unknown scope %q", d.Scope)
	}
	if ActionRank(d.Action) == 0 {
		return fmt.Errorf("unknown action %q (use log, challenge, tarpit or block)", d.Action)
	}
	switch d.Origin {
	case OriginScoring, OriginScenario, OriginDecoy, OriginFeed, OriginManual, OriginCollab:
	default:
		return fmt.Errorf("unknown origin %q", d.Origin)
	}
	if len(d.Scenario) > MaxScenario || len(d.Reason) > MaxReason {
		return errors.New("scenario or reason too long")
	}
	if d.EnforceInShadow && d.Origin != OriginManual {
		return errors.New("enforce_in_shadow is only allowed on manual decisions")
	}
	if d.ExpiresAt.IsZero() || !d.ExpiresAt.After(d.CreatedAt) {
		return errors.New("expires_at must be after created_at")
	}
	if d.ExpiresAt.Sub(d.CreatedAt) > MaxDuration {
		d.ExpiresAt = d.CreatedAt.Add(MaxDuration)
	}
	return nil
}

// Priority orders matching decisions: enforcing before shadow; then
// enforcing actions (challenge, tarpit, block) before log, so a manual
// log decision never hides an automatic block; then manual before
// automatic (an operator's challenge outranks an automatic block); then
// block > tarpit > challenge; then enforce_in_shadow, so that blocking a
// wider range does not switch off an address that must always be blocked;
// then the later expiry. The rollout gate applies allowlists afterwards.
func Priority(a, b Decision) bool {
	if a.Shadow != b.Shadow {
		return !a.Shadow
	}
	ae, be := ActionRank(a.Action) > 1, ActionRank(b.Action) > 1
	if ae != be {
		return ae
	}
	am, bm := a.Origin == OriginManual, b.Origin == OriginManual
	if am != bm {
		return am
	}
	if ra, rb := ActionRank(a.Action), ActionRank(b.Action); ra != rb {
		return ra > rb
	}
	if a.EnforceInShadow != b.EnforceInShadow {
		return a.EnforceInShadow
	}
	return a.ExpiresAt.After(b.ExpiresAt)
}

// Key identifies a decision for deduplication.
type Key struct {
	Scope  Scope
	Value  string
	Action string
	Source string // what can withdraw the decision, when not the store alone
}

// FeedReasonPrefix starts the reason of every decision a feed's scenario
// makes, followed by the feed's name.
const FeedReasonPrefix = "feed scenario "

// KeyOf returns d's deduplication key. Decisions that can be withdrawn on
// their own have their own key: a feed drops what it no longer lists, and
// switching deception off releases decoy decisions. Merged with others, they
// would take a decision away that something else still asks for, or leave
// one behind that nothing does.
func KeyOf(d Decision) Key {
	k := Key{Scope: d.Scope, Value: d.Value, Action: d.Action}
	switch d.Origin {
	case OriginDecoy:
		k.Source = d.Origin
	case OriginFeed, OriginCollab:
		k.Source = d.Origin + "|" + d.Scenario
		if strings.HasPrefix(d.Reason, FeedReasonPrefix) {
			k.Source += "|" + d.Reason // two feeds can ship a scenario of one name
		}
	}
	return k
}

// Skip leaves decisions out of a lookup.
type Skip struct {
	Action string
	Origin string
}

func (k Skip) match(d *Decision) bool {
	return k.Action != "" && d.Action == k.Action || k.Origin != "" && d.Origin == k.Origin
}

// Delta is one change in the decision stream.
type Delta struct {
	Cursor  int64      `json:"cursor"`
	New     []Decision `json:"new,omitempty"`
	Deleted []Deleted  `json:"deleted,omitempty"`
	// Resync tells the client its cursor is no longer covered by the
	// retained history: it must fetch a fresh snapshot.
	Resync bool `json:"resync,omitempty"`
}

// Deleted identifies a removed decision.
type Deleted struct {
	ID    int64  `json:"id"`
	Scope Scope  `json:"scope"`
	Value string `json:"value"`
}

// Filter selects decisions for List and Stream.
type Filter struct {
	Scopes        []Scope
	Origins       []string
	IncludeShadow bool
	Limit         int
}

func (f Filter) match(d Decision) bool {
	if d.Shadow && !f.IncludeShadow {
		return false
	}
	if len(f.Scopes) > 0 && !containsScope(f.Scopes, d.Scope) {
		return false
	}
	if len(f.Origins) > 0 {
		ok := false
		for _, o := range f.Origins {
			if o == d.Origin {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func containsScope(ss []Scope, s Scope) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// ParseScopes parses a comma-separated scope list.
func ParseScopes(s string) ([]Scope, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []Scope
	for _, p := range strings.Split(s, ",") {
		sc := Scope(strings.TrimSpace(p))
		if !containsScope(AllScopes, sc) {
			return nil, fmt.Errorf("unknown scope %q", sc)
		}
		out = append(out, sc)
	}
	return out, nil
}
