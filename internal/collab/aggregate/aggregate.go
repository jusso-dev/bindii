// Package aggregate is the reference aggregation for community signals:
// it accepts signed batches from registered nodes and turns independent,
// corroborated reports into community feed entries, with controls against
// poisoning (false-flag reports against innocent addresses, and attempts
// to hide attacker infrastructure).
//
// The controls work together:
//   - Evidence weighting: canary and decoy evidence count more than
//     behavioural scores.
//   - Reporter reputation in [0, 1]: new nodes start low and gain trust
//     with age and with reports independently confirmed; contradicted or
//     retracted reports cost reputation.
//   - Quorum: an address is published only when enough independent
//     reporters (distinct nodes, from distinct networks where possible)
//     with enough combined reputation agree within the window.
//   - Honeypot nodes operated by the project confirm with high weight.
//   - Benign infrastructure (verified crawlers, CDNs, public resolvers,
//     monitoring, cloud health checks) is never published.
//   - Rate limits per node, anomaly detection (one node suddenly
//     targeting one ASN), and Sybil checks (clusters of new nodes
//     registered together that co-report the same addresses) quarantine
//     suspicious reporters, and withdraw entries that lose quorum.
//   - Entries expire quickly unless reconfirmed, and every addition and
//     removal is recorded in a changelog; disputes suppress an address at
//     once.
//
// The aggregator is deterministic given its inputs and clock, so it can
// be simulated and tested, and reused by a future community server.
package aggregate

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/collab"
)

// Config tunes the aggregation.
type Config struct {
	Window          time.Duration // reports considered for quorum (24h)
	EntryTTL        time.Duration // community entries expire unless reconfirmed (48h)
	MinReporters    int           // independent reporters required (3)
	MinReputation   float64       // combined weight required (1.5)
	InitialRep      float64       // reputation of a new node (0.2)
	HoneypotRep     float64       // reputation of a project honeypot (1.0)
	MaxRep          float64       // reputation ceiling for ordinary nodes (0.95)
	MaxPerHour      int           // signals per node per hour (rate limit)
	MaxReports      int           // reports held in total (memory bound, 2,000,000)
	MaxNodes        int           // registered nodes (100,000)
	MaxBatchAge     time.Duration // stale batches are rejected (1h)
	MaxClockSkew    time.Duration // batches from the future are rejected (5m)
	AnomalyWindow   time.Duration // recent reports examined for sudden targeting (6h)
	AnomalyShare    float64       // share of recently reported addresses in one network that is suspicious (0.8)
	AnomalyMin      int           // distinct recent addresses before the anomaly check applies (50)
	SybilWindow     time.Duration // nodes registered within this window can form a cluster (1h)
	SybilMinCluster int           // new nodes in a cluster (3)
	SybilMinShared  int           // uncorroborated addresses a pair must co-report (3)
	ConfirmPerDay   int           // confirmations a node can earn per day (5)
	// Established is the number of confirmations after which a node is
	// established (with at least EstablishedAge). Until then all new nodes
	// reporting an address share a single seat in the quorum, and age does
	// not raise reputation.
	Established    int
	EstablishedAge time.Duration // (14 days)
	// HoneypotConfirmPerDay caps confirmations a node earns a day from
	// addresses published through the honeypot rule (1), since an
	// attacker can drive a honeypot with addresses it controls.
	HoneypotConfirmPerDay int
	// SybilMaxPerAddress bounds how many new nodes per address are paired
	// in the Sybil check (64), keeping Publish linear in reporters.
	SybilMaxPerAddress int
	RegistrationAge    time.Duration // signed registrations older than this are refused (10m)
	ChangelogSize      int           // feed changes kept for transparency (10000)
	// TargetASN looks up the network of a reported address on the
	// service (for example from an ASN database). The ASN a node puts in
	// a signal is never trusted for anomaly detection or confirmation
	// credit. Without a lookup, addresses are grouped by /16 (IPv4) or /32
	// (IPv6).
	TargetASN func(netip.Addr) uint32
}

// DefaultConfig matches the documented reference values.
func DefaultConfig() Config {
	return Config{Window: 24 * time.Hour, EntryTTL: 48 * time.Hour, MinReporters: 3, MinReputation: 1.5,
		InitialRep: 0.2, HoneypotRep: 1.0, MaxRep: 0.95, MaxPerHour: collab.MaxSignalsPerHour, MaxReports: 2_000_000, MaxNodes: 100_000, MaxBatchAge: time.Hour,
		MaxClockSkew: 5 * time.Minute, AnomalyWindow: 6 * time.Hour, AnomalyShare: 0.8, AnomalyMin: 50,
		SybilWindow: time.Hour, SybilMinCluster: 3, SybilMinShared: 3, ConfirmPerDay: 5, Established: 10,
		EstablishedAge: 14 * 24 * time.Hour, HoneypotConfirmPerDay: 1, SybilMaxPerAddress: 64,
		RegistrationAge: 10 * time.Minute, ChangelogSize: 10000}
}

// evidenceWeight scales a reporter's reputation by the evidence strength.
func evidenceWeight(e collab.Evidence) float64 {
	switch e {
	case collab.EvidenceCanaryReuse:
		return 1.0
	case collab.EvidenceDecoyHit:
		return 0.9
	case collab.EvidenceScenarioMatch:
		return 0.6
	case collab.EvidenceScoreThreshold:
		return 0.4
	}
	return 0
}

// Node is a registered reporter.
type Node struct {
	ID           string
	Key          ed25519.PublicKey
	ASN          uint32 // the network the service saw the node register from (independence); 0 is unknown
	RegisteredAt time.Time
	Honeypot     bool
	Reputation   float64
	Quarantined  string // reason, when quarantined
	Revoked      bool
	confirmed    int
	contradicted int
	confDay      time.Time       // day of the confirmation budget
	confToday    int             // confirmations earned that day
	hpToday      int             // of which through the honeypot rule
	confNets     map[string]bool // target networks already credited
	hourStart    time.Time
	hourCount    int
	netCounts    map[string]int // lifetime reports per target network (baseline)
	reports      int
	recent       []recentReport // reports inside the anomaly window
	held         []heldReport   // reports held while quarantined
	released     bool           // released from a Sybil quarantine: not re-linked
	sybil        bool           // the current quarantine is a Sybil one
	upheld       int            // upheld disputes (each halves reputation)
	// benign holds the benign addresses the node has been penalised for
	// (at most maxBenignSeen; by then it has no standing left to lose).
	benign map[string]bool
}

const maxBenignSeen = 1000

type recentReport struct {
	net string
	ip  string
	at  time.Time
}

type heldReport struct {
	ip string
	r  report
}

// report is one accepted signal from one node.
type report struct {
	node     string
	evidence collab.Evidence
	at       time.Time // observed (node supplied)
	recv     time.Time // received by the service
	scenario string
}

// Entry is a published community feed entry.
type Entry struct {
	IP         string    `json:"ip"`
	Reporters  int       `json:"reporters"`
	Weight     float64   `json:"weight"`
	Evidence   string    `json:"evidence"` // strongest evidence seen
	Scenarios  []string  `json:"scenarios,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	ExpiresAt  time.Time `json:"expires_at"`
	Confirmed  bool      `json:"honeypot_confirmed"`
	ReasonCode string    `json:"reason"`
}

// Change is one feed changelog record (transparency).
type Change struct {
	At     time.Time `json:"at"`
	IP     string    `json:"ip"`
	Op     string    `json:"op"` // added | removed
	Reason string    `json:"reason"`
}

// Aggregator holds nodes, reports and published entries.
type Aggregator struct {
	cfg    Config
	now    func() time.Time
	benign *BenignList

	mu        sync.Mutex
	nodes     map[string]*Node
	reports   map[string][]report // ip -> reports within the window
	batches   map[string]time.Time
	published map[string]*Entry
	// contrib keeps each published address's votes (node -> strongest
	// evidence), so the entry can be re-checked when a contributor is
	// revoked, quarantined or contradicted.
	contrib   map[string]map[string]collab.Evidence
	everPub   map[string]time.Time // addresses published recently (not Sybil evidence)
	disputes  map[string]*dispute
	changelog []Change
}

// reportCount returns how many reports are held. It is computed rather
// than tracked, so quarantines, disputes and releases cannot skew it.
func (a *Aggregator) reportCount() int {
	n := 0
	for _, rs := range a.reports {
		n += len(rs)
	}
	// Reports held for review take memory like any other.
	for _, x := range a.nodes {
		n += len(x.held)
	}
	for _, d := range a.disputes {
		n += len(d.held)
	}
	return n
}

type dispute struct {
	reason    string
	reporters map[string]bool // nodes that reported the address before the dispute
	held      []report        // the address's reports, restored if the dispute is rejected
}

// New returns an aggregator.
func New(cfg Config, benign *BenignList, now func() time.Time) *Aggregator {
	if now == nil {
		now = time.Now
	}
	if benign == nil {
		benign = &BenignList{}
	}
	return &Aggregator{cfg: cfg, now: now, benign: benign, nodes: map[string]*Node{}, reports: map[string][]report{},
		batches: map[string]time.Time{}, published: map[string]*Entry{}, contrib: map[string]map[string]collab.Evidence{},
		everPub: map[string]time.Time{}, disputes: map[string]*dispute{}}
}

// Register adds a node. Honeypot nodes (project operated) start with the
// honeypot reputation; others start low. asn is the network the service
// observed the registration from (not a value the node chooses).
func (a *Aggregator) Register(pub ed25519.PublicKey, asn uint32, honeypot bool) *Node {
	a.mu.Lock()
	defer a.mu.Unlock()
	id := collab.NodeID(pub)
	if n, ok := a.nodes[id]; ok {
		return n
	}
	rep := a.cfg.InitialRep
	if honeypot {
		rep = a.cfg.HoneypotRep
	}
	n := &Node{ID: id, Key: pub, ASN: asn, RegisteredAt: a.now(), Honeypot: honeypot, Reputation: rep,
		netCounts: map[string]int{}, confNets: map[string]bool{}}
	a.nodes[id] = n
	return n
}

// ErrRegistered is returned when a signed registration names a node that
// is already registered.
var ErrRegistered = errors.New("node already registered")

// RegisterSigned registers a node from a signed registration (see
// collab.Registration), proving possession of the key.
func (a *Aggregator) RegisterSigned(raw []byte, asn uint32) (*Node, error) {
	pub, err := collab.ParseRegistration(raw, a.now(), a.cfg.RegistrationAge)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	n, exists := a.nodes[collab.NodeID(pub)]
	revoked := exists && n.Revoked
	full := a.cfg.MaxNodes > 0 && len(a.nodes) >= a.cfg.MaxNodes
	a.mu.Unlock()
	if revoked {
		return nil, ErrRevoked
	}
	if exists {
		return n, ErrRegistered
	}
	if full {
		return nil, ErrFull
	}
	return a.Register(pub, asn, false), nil
}

// Revoke stops accepting a node's reports (for example a stolen key),
// drops the reports it made and withdraws entries that no longer reach
// quorum without it.
func (a *Aggregator) Revoke(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n, ok := a.nodes[id]; ok {
		n.Revoked = true
		n.held = nil
	}
	a.takeReportsLocked(id)
	a.recheckPublishedLocked(a.now())
}

// Release lifts a quarantine after review: the reports held while the
// node was quarantined are restored (those still inside the window). A
// node released from a Sybil quarantine is not linked as a Sybil again.
func (a *Aggregator) Release(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n, ok := a.nodes[id]
	if !ok || n.Quarantined == "" {
		return
	}
	now := a.now()
	n.Quarantined = ""
	n.recent = nil
	if n.sybil {
		n.released = true
	}
	n.sybil = false
	for _, h := range n.held {
		if now.Sub(h.r.at) <= a.cfg.Window {
			a.reports[h.ip] = append(a.reports[h.ip], h.r)
		}
	}
	n.held = nil
}

// quarantineLocked quarantines a node, holding its reports for review.
func (a *Aggregator) quarantineLocked(n *Node, reason string, now time.Time) {
	n.Quarantined = reason
	n.held = append(n.held, a.takeReportsLocked(n.ID)...)
	a.recheckPublishedLocked(now)
}

// Errors returned by Submit.
var (
	ErrUnknownNode = errors.New("unknown or revoked node")
	ErrReplay      = errors.New("batch already received")
	ErrStale       = errors.New("batch is stale or from the future")
	ErrRateLimited = errors.New("node exceeded its signal rate")
	ErrQuarantined = errors.New("node is quarantined pending review")
	ErrFull        = errors.New("aggregator is at capacity; retry later")
	ErrRevoked     = errors.New("node key revoked")
)

// targetNet is the service's view of the network a reported address is
// in: its ASN from the service's own lookup, or a wide prefix.
func (a *Aggregator) targetNet(ip string) string {
	p, err := netip.ParseAddr(ip)
	if err != nil {
		return "invalid"
	}
	p = p.Unmap()
	if a.cfg.TargetASN != nil {
		if asn := a.cfg.TargetASN(p); asn != 0 {
			return fmt.Sprintf("as%d", asn)
		}
	}
	bits := 16
	if p.Is6() {
		bits = 32
	}
	pp, _ := p.Prefix(bits)
	return pp.String()
}

// Submit verifies and accepts a batch. It rejects unknown or revoked
// nodes, bad signatures, replays (batch ids are remembered for the
// staleness window) and stale or future batches. A batch that would take
// the node over its hourly rate is rejected whole and its id is not
// consumed, so the node can resend a smaller batch later.
func (a *Aggregator) Submit(raw []byte) (accepted int, err error) {
	b, err := collab.ParseBatch(raw)
	if err != nil {
		return 0, err
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	n, ok := a.nodes[b.NodeID]
	if !ok || n.Revoked {
		return 0, ErrUnknownNode
	}
	if err := b.Verify(n.Key); err != nil {
		return 0, err
	}
	if n.Quarantined != "" {
		return 0, ErrQuarantined
	}
	if now.Sub(b.SentAt) > a.cfg.MaxBatchAge || b.SentAt.Sub(now) > a.cfg.MaxClockSkew {
		return 0, ErrStale
	}
	key := b.NodeID + "|" + b.BatchID
	if _, dup := a.batches[key]; dup {
		return 0, ErrReplay
	}
	var fresh []collab.Signal
	for _, s := range b.Signals {
		if now.Sub(s.ObservedAt) <= a.cfg.Window && s.ObservedAt.Sub(now) <= a.cfg.MaxClockSkew {
			fresh = append(fresh, s)
		}
	}
	if now.Sub(n.hourStart) >= time.Hour {
		n.hourStart, n.hourCount = now, 0
	}
	if n.hourCount+len(fresh) > a.cfg.MaxPerHour {
		return 0, ErrRateLimited
	}
	if a.cfg.MaxReports > 0 && a.reportCount()+len(fresh) > a.cfg.MaxReports {
		return 0, ErrFull
	}
	a.batches[key] = now
	for k, at := range a.batches {
		if now.Sub(at) > a.cfg.MaxBatchAge+a.cfg.MaxClockSkew {
			delete(a.batches, k)
		}
	}
	for _, s := range fresh {
		net := a.targetNet(s.IP)
		n.hourCount++
		n.reports++
		n.netCounts[net]++
		n.recent = append(n.recent, recentReport{net, s.IP, now})
		a.reports[s.IP] = append(a.reports[s.IP], report{node: n.ID, evidence: s.Evidence, at: s.ObservedAt, recv: now, scenario: s.Scenario})
		accepted++
	}
	if a.anomalyLocked(n, now) {
		// The reports are held for review (restored on Release), so the
		// batch id stays consumed.
		return 0, ErrQuarantined
	}
	return accepted, nil
}

// anomalyLocked quarantines a node whose recent reports suddenly
// concentrate on one network (a campaign against one organisation). The
// network comes from the service's own lookup. It counts distinct
// addresses, so one persistent attacker reported every minute is not a
// campaign, and it ignores networks the node's established baseline
// already concentrates on.
func (a *Aggregator) anomalyLocked(n *Node, now time.Time) bool {
	cut := 0
	for cut < len(n.recent) && now.Sub(n.recent[cut].at) > a.cfg.AnomalyWindow {
		cut++
	}
	n.recent = n.recent[cut:]
	if n.Honeypot {
		return false
	}
	ips := map[string]string{}
	recentPerNet := map[string]int{}
	for _, r := range n.recent {
		ips[r.ip] = r.net
		recentPerNet[r.net]++
	}
	if len(ips) < a.cfg.AnomalyMin {
		return false
	}
	counts := map[string]int{}
	for _, net := range ips {
		counts[net]++
	}
	nets := make([]string, 0, len(counts))
	for net := range counts {
		nets = append(nets, net)
	}
	sort.Strings(nets)
	for _, net := range nets {
		share := float64(counts[net]) / float64(len(ips))
		if share < a.cfg.AnomalyShare {
			continue
		}
		baseTotal := n.reports - len(n.recent)
		baseShare := 0.0
		if baseTotal > 0 {
			baseShare = float64(n.netCounts[net]-recentPerNet[net]) / float64(baseTotal)
		}
		if baseTotal >= a.cfg.AnomalyMin && baseShare >= a.cfg.AnomalyShare/2 {
			continue // not sudden: the node has always seen this network
		}
		a.quarantineLocked(n, fmt.Sprintf("%.0f%% of recently reported addresses are in %s", 100*share, net), now)
		return true
	}
	return false
}

// takeReportsLocked removes and returns a node's reports.
func (a *Aggregator) takeReportsLocked(id string) []heldReport {
	var taken []heldReport
	for ip, rs := range a.reports {
		out := rs[:0]
		for _, r := range rs {
			if r.node != id {
				out = append(out, r)
			} else {
				taken = append(taken, heldReport{ip, r})
			}
		}
		if len(out) == 0 {
			delete(a.reports, ip)
		} else {
			a.reports[ip] = out
		}
	}
	return taken
}

// established reports whether a node has an independent track record.
func (a *Aggregator) established(n *Node) bool {
	return n.Honeypot || (n.confirmed >= a.cfg.Established && n.Reputation > a.cfg.InitialRep &&
		a.now().Sub(n.RegisteredAt) >= a.cfg.EstablishedAge)
}

// sybilLocked quarantines clusters of new nodes registered close together
// that co-report the same uncorroborated addresses. Addresses that a
// honeypot or an established node also reported, or that were published,
// are what honest nodes share (common scanners) and do not link nodes; a
// false flag has no such corroboration. Pairs of new nodes registered
// within SybilWindow that co-report at least SybilMinShared such
// addresses are linked, and connected groups of at least SybilMinCluster
// are quarantined. Padding with unique addresses does not hide the shared
// targets, and released nodes are not linked again.
func (a *Aggregator) sybilLocked(now time.Time) {
	type pair struct{ x, y string }
	shared := map[pair]int{}
	for ip, rs := range a.reports {
		if _, pub := a.everPub[ip]; pub {
			continue
		}
		seen := map[string]bool{}
		var fresh []*Node
		corroborated := false
		for _, r := range rs {
			n := a.nodes[r.node]
			if n == nil || n.Revoked || n.Quarantined != "" {
				continue
			}
			if a.established(n) {
				corroborated = true
				break
			}
			if !seen[n.ID] && !n.released {
				seen[n.ID] = true
				fresh = append(fresh, n)
			}
		}
		if corroborated {
			continue
		}
		if max := a.cfg.SybilMaxPerAddress; max > 0 && len(fresh) > max {
			// The earliest registered are enough to expose a cluster.
			sort.Slice(fresh, func(i, j int) bool {
				if !fresh[i].RegisteredAt.Equal(fresh[j].RegisteredAt) {
					return fresh[i].RegisteredAt.Before(fresh[j].RegisteredAt)
				}
				return fresh[i].ID < fresh[j].ID
			})
			fresh = fresh[:max]
		}
		for i := 0; i < len(fresh); i++ {
			for j := i + 1; j < len(fresh); j++ {
				d := fresh[i].RegisteredAt.Sub(fresh[j].RegisteredAt)
				if d < 0 {
					d = -d
				}
				if d > a.cfg.SybilWindow {
					continue
				}
				x, y := fresh[i].ID, fresh[j].ID
				if y < x {
					x, y = y, x
				}
				shared[pair{x, y}]++
			}
		}
	}
	adj := map[string][]string{}
	for p, c := range shared {
		if c >= a.cfg.SybilMinShared {
			adj[p.x] = append(adj[p.x], p.y)
			adj[p.y] = append(adj[p.y], p.x)
		}
	}
	ids := make([]string, 0, len(adj))
	for id := range adj {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	visited := map[string]bool{}
	for _, start := range ids {
		if visited[start] {
			continue
		}
		var comp []string
		stack := []string{start}
		visited[start] = true
		for len(stack) > 0 {
			id := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			comp = append(comp, id)
			for _, nb := range adj[id] {
				if !visited[nb] {
					visited[nb] = true
					stack = append(stack, nb)
				}
			}
		}
		if len(comp) < a.cfg.SybilMinCluster {
			continue
		}
		for _, id := range comp {
			a.nodes[id].sybil = true
			a.quarantineLocked(a.nodes[id], fmt.Sprintf("registered close to %d other new nodes that report the same uncorroborated addresses", len(comp)-1), now)
		}
	}
}

// Publish recomputes the community feed: reputations are refreshed,
// expired reports and entries are dropped, Sybil clusters quarantined,
// and addresses that reach quorum published (or refreshed). It returns
// the current entries, sorted.
func (a *Aggregator) Publish() []Entry {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range a.nodes {
		a.adjustLocked(n)
	}
	for ip, rs := range a.reports {
		out := rs[:0]
		for _, r := range rs {
			if now.Sub(r.at) <= a.cfg.Window {
				out = append(out, r)
			}
		}
		if len(out) == 0 {
			delete(a.reports, ip)
		} else {
			a.reports[ip] = out
		}
	}
	for k, at := range a.everPub {
		if now.Sub(at) > a.cfg.Window+a.cfg.EntryTTL {
			delete(a.everPub, k)
		}
	}
	for _, n := range a.nodes {
		// Held reports are released only while in the window.
		n.held = slices.DeleteFunc(n.held, func(h heldReport) bool { return now.Sub(h.r.at) > a.cfg.Window })
	}
	for _, d := range a.disputes {
		d.held = slices.DeleteFunc(d.held, func(r report) bool { return now.Sub(r.at) > a.cfg.Window })
	}
	a.sybilLocked(now)
	ips := make([]string, 0, len(a.reports))
	for ip := range a.reports {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		rs := a.reports[ip]
		e, best, viaHoneypot, ok := a.evaluateLocked(ip, rs, now)
		if !ok {
			continue
		}
		cur, had := a.published[ip]
		if had {
			e.FirstSeen = cur.FirstSeen
		} else {
			if _, before := a.everPub[ip]; !before {
				// Published in the last few days, it was there to copy:
				// reporting it proves nothing.
				a.creditLocked(ip, best, viaHoneypot, now)
			}
			a.logLocked(now, ip, "added", e.ReasonCode)
		}
		a.published[ip] = e
		a.everPub[ip] = now
		cv := a.contrib[ip]
		if cv == nil {
			cv = map[string]collab.Evidence{}
			a.contrib[ip] = cv
		}
		for id, r := range best {
			if r.evidence.Strength() > cv[id].Strength() {
				cv[id] = r.evidence
			}
		}
	}
	a.recheckPublishedLocked(now)
	out := make([]Entry, 0, len(a.published))
	for _, e := range a.published {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// tally turns votes (node -> evidence) into quorum weight. Nodes in the
// same network count once, at the strongest weight among them, and as
// established if one of them is. Nodes without an
// established track record share a single seat, whatever networks they
// are in, so any number of new keys cannot add up to a quorum.
func (a *Aggregator) tally(votes map[string]collab.Evidence) (reporters int, weight float64, honeypot bool) {
	type seat struct {
		w   float64
		est bool
	}
	byNet := map[string]seat{}
	for id, ev := range votes {
		n := a.nodes[id]
		if n == nil || n.Revoked || n.Quarantined != "" {
			continue
		}
		w := n.Reputation * evidenceWeight(ev)
		hpHit := n.Honeypot && ev.Strength() >= collab.EvidenceDecoyHit.Strength()
		if hpHit {
			// A decoy or canary hit on a project honeypot is verified by
			// construction; its behavioural scores are weighted as usual
			// and do not open the honeypot quorum.
			w = n.Reputation
		}
		if w <= 0 {
			continue // a node with no standing is not a reporter
		}
		est := a.established(n)
		honeypot = honeypot || hpHit
		net := netKey(n)
		// The seat has the standing of its best node and the weight of its
		// strongest report. So a further report never counts against an
		// address, whoever makes it.
		cur := byNet[net]
		byNet[net] = seat{max(cur.w, w), cur.est || est}
	}
	newSeat := 0.0
	for _, s := range byNet {
		if s.est {
			reporters++
			weight += s.w
		} else if s.w > newSeat {
			newSeat = s.w
		}
	}
	if newSeat > 0 {
		reporters++
		weight += newSeat
	}
	return reporters, weight, honeypot
}

// quorum reports whether the tally is enough to publish, and whether it
// relies on the honeypot rule.
func (a *Aggregator) quorum(reporters int, weight float64, honeypot bool) (ok, viaHoneypot bool) {
	if reporters >= a.cfg.MinReporters && weight >= a.cfg.MinReputation {
		return true, false
	}
	// A honeypot confirmation counts as quorum together with one more
	// independent reporter.
	if honeypot && reporters >= 2 && weight >= a.cfg.MinReputation*0.75 {
		return true, true
	}
	return false, false
}

// recheckPublishedLocked withdraws entries that expired, were disputed,
// became benign, or no longer reach quorum with their contributors'
// current standing (after a revocation, quarantine or contradiction).
func (a *Aggregator) recheckPublishedLocked(now time.Time) {
	ips := make([]string, 0, len(a.published))
	for ip := range a.published {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		e := a.published[ip]
		reason := ""
		switch {
		case !now.Before(e.ExpiresAt):
			reason = "expired"
		case a.disputes[ip] != nil:
			reason = "disputed"
		case a.benign.Contains(ip):
			reason = "benign infrastructure"
		default:
			if ok, _ := a.quorum(a.tally(a.contrib[ip])); !ok {
				reason = "quorum lost (reporter revoked, quarantined or contradicted)"
			}
		}
		if reason != "" {
			delete(a.published, ip)
			delete(a.contrib, ip)
			a.logLocked(now, ip, "removed", reason)
		}
	}
}

func (a *Aggregator) logLocked(at time.Time, ip, op, reason string) {
	a.changelog = append(a.changelog, Change{At: at, IP: ip, Op: op, Reason: reason})
	if over := len(a.changelog) - a.cfg.ChangelogSize; over > 0 {
		a.changelog = append([]Change(nil), a.changelog[over:]...)
	}
}

// Changelog returns the feed changes since (inclusive), oldest first.
func (a *Aggregator) Changelog(since time.Time) []Change {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Change
	for _, c := range a.changelog {
		if !c.At.Before(since) {
			out = append(out, c)
		}
	}
	return out
}

// netKey is the independence bucket of a node: the ASN it registered
// from. Nodes whose network is unknown share one bucket.
func netKey(n *Node) string { return fmt.Sprintf("as%d", n.ASN) }

// evaluateLocked applies quorum to one address. It returns the entry,
// each voting node's strongest report, and whether quorum relied on the
// honeypot rule.
func (a *Aggregator) evaluateLocked(ip string, rs []report, now time.Time) (*Entry, map[string]report, bool, bool) {
	if a.disputes[ip] != nil {
		return nil, nil, false, false
	}
	if a.benign.Contains(ip) {
		// Benign infrastructure is never published; reporting it costs
		// reputation once per node and address (a mistake or a
		// false-flag attempt).
		for _, r := range rs {
			if n := a.nodes[r.node]; n != nil && !n.Honeypot && !n.benign[ip] && len(n.benign) < maxBenignSeen {
				if n.benign == nil {
					n.benign = map[string]bool{}
				}
				n.benign[ip] = true
				n.contradicted++
				a.adjustLocked(n)
			}
		}
		delete(a.reports, ip)
		return nil, nil, false, false
	}
	// One vote per node: its strongest evidence.
	best := map[string]report{}
	for _, r := range rs {
		n := a.nodes[r.node]
		if n == nil || n.Revoked || n.Quarantined != "" {
			continue
		}
		if cur, ok := best[r.node]; !ok || r.evidence.Strength() > cur.evidence.Strength() {
			best[r.node] = r
		}
	}
	votes := map[string]collab.Evidence{}
	strongest := collab.Evidence("")
	first, last := now, time.Time{}
	scen := map[string]bool{}
	for id, r := range best {
		votes[id] = r.evidence
		if r.evidence.Strength() > strongest.Strength() {
			strongest = r.evidence
		}
		if r.at.Before(first) {
			first = r.at
		}
		if r.recv.After(last) {
			last = r.recv // server receipt time: expiry rests on server facts
		}
		if r.scenario != "" {
			scen[r.scenario] = true
		}
	}
	reporters, weight, honeypot := a.tally(votes)
	ok, viaHoneypot := a.quorum(reporters, weight, honeypot)
	if !ok {
		return nil, nil, false, false
	}
	if honeypot && !viaHoneypot {
		// The honeypot may still be what made up the ordinary quorum. An
		// attacker decides what a honeypot sees, so confirmations that rest
		// on one stay limited (see creditLocked).
		others := map[string]collab.Evidence{}
		for id, ev := range votes {
			if !a.nodes[id].Honeypot {
				others[id] = ev
			}
		}
		enough, _ := a.quorum(a.tally(others))
		viaHoneypot = !enough
	}
	names := make([]string, 0, len(scen))
	for s := range scen {
		names = append(names, s)
	}
	sort.Strings(names)
	reason := fmt.Sprintf("%d independent reporters, weight %.2f", reporters, weight)
	if honeypot {
		reason += ", honeypot confirmed"
	}
	return &Entry{IP: ip, Reporters: reporters, Weight: math.Round(weight*100) / 100, Evidence: string(strongest),
		Scenarios: names, FirstSeen: first, LastSeen: last, ExpiresAt: last.Add(a.cfg.EntryTTL), Confirmed: honeypot,
		ReasonCode: reason}, best, viaHoneypot, true
}

// creditLocked records confirmations when an address is first published.
// Only reports received before publication count (echoes of the public
// feed earn nothing). When quorum relied on the honeypot rule, only
// reports received before the honeypot's own report count. A node earns
// at most one confirmation per target network (from the service's own
// lookup) and at most ConfirmPerDay a day.
func (a *Aggregator) creditLocked(ip string, best map[string]report, viaHoneypot bool, now time.Time) {
	var hpFirst time.Time
	if viaHoneypot {
		for id, r := range best {
			if n := a.nodes[id]; n != nil && n.Honeypot && (hpFirst.IsZero() || r.recv.Before(hpFirst)) {
				hpFirst = r.recv
			}
		}
		// The strongest report is kept per node; look for the honeypot's
		// earliest receipt among all its reports.
		for _, r := range a.reports[ip] {
			if n := a.nodes[r.node]; n != nil && n.Honeypot && r.recv.Before(hpFirst) {
				hpFirst = r.recv
			}
		}
	}
	net := a.targetNet(ip)
	day := now.UTC().Truncate(24 * time.Hour)
	ids := make([]string, 0, len(best))
	for id := range best {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		n := a.nodes[id]
		if n == nil || n.Honeypot {
			continue
		}
		if viaHoneypot {
			earliest := best[id].recv
			for _, r := range a.reports[ip] {
				if r.node == id && r.recv.Before(earliest) {
					earliest = r.recv
				}
			}
			if !earliest.Before(hpFirst) {
				continue
			}
		}
		if !n.confDay.Equal(day) {
			n.confDay, n.confToday, n.hpToday = day, 0, 0
		}
		if n.confToday >= a.cfg.ConfirmPerDay || n.confNets[net] || (viaHoneypot && n.hpToday >= a.cfg.HoneypotConfirmPerDay) {
			continue
		}
		n.confNets[net] = true
		n.confToday++
		if viaHoneypot {
			n.hpToday++
		}
		n.confirmed++
		a.adjustLocked(n)
	}
}

// adjustLocked recomputes a node's reputation from age, confirmations
// and contradictions. Age only counts once the node has a track record
// (in proportion to its confirmations, up to Established), so keys
// cannot gain standing by waiting.
func (a *Aggregator) adjustLocked(n *Node) {
	if n.Honeypot {
		return
	}
	ageDays := a.now().Sub(n.RegisteredAt).Hours() / 24
	track := 1.0
	if a.cfg.Established > 0 {
		track = math.Min(float64(n.confirmed)/float64(a.cfg.Established), 1)
	}
	age := math.Min(ageDays/90, 1) * 0.2 * track // up to +0.2 over 90 days
	conf := math.Min(float64(n.confirmed)/50, 1) * 0.6
	pen := float64(n.contradicted) * 0.1
	rep := math.Max(0, math.Min(a.cfg.MaxRep, a.cfg.InitialRep+age+conf-pen))
	// Each upheld dispute halves what is left: repeated false reports
	// remove a reporter's standing in a few steps.
	n.Reputation = rep * math.Pow(0.5, float64(n.upheld))
}

// Contradict records that a node's report was wrong, lowers its
// reputation and withdraws entries that no longer reach quorum.
func (a *Aggregator) Contradict(nodeID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n, ok := a.nodes[nodeID]; ok {
		n.contradicted++
		a.adjustLocked(n)
	}
	a.recheckPublishedLocked(a.now())
}

// canonicalIP spells an address as signals do (see collab.Signal.Validate).
func canonicalIP(s string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return s
}

// Dispute removes an address from the feed at once and suppresses it
// until the dispute is resolved. Reporters are only penalised if the
// dispute is upheld (a dispute is a request, not a verdict).
func (a *Aggregator) Dispute(ip, reason string) {
	ip = canonicalIP(ip)
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.disputes[ip]
	if d == nil {
		d = &dispute{reporters: map[string]bool{}}
		a.disputes[ip] = d
	}
	d.reason = reason
	for _, r := range a.reports[ip] {
		d.reporters[r.node] = true
	}
	for id := range a.contrib[ip] {
		d.reporters[id] = true
	}
	d.held = append(d.held, a.reports[ip]...)
	delete(a.reports, ip)
	if _, ok := a.published[ip]; ok {
		delete(a.published, ip)
		delete(a.contrib, ip)
		a.logLocked(a.now(), ip, "removed", "disputed: "+reason)
	}
}

// ResolveDispute closes a dispute. When upheld, the address stays
// suppressed and every node that reported it loses reputation (0.1, then
// half of what remains). When rejected, the suppression is lifted with no
// penalty and the held reports are restored.
func (a *Aggregator) ResolveDispute(ip string, upheld bool) {
	ip = canonicalIP(ip)
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.disputes[ip]
	if d == nil {
		return
	}
	if !upheld {
		// Rejected: lift the suppression and restore the reports that
		// are still in the window, so the address is evaluated again.
		now := a.now()
		for _, r := range d.held {
			if now.Sub(r.at) <= a.cfg.Window {
				a.reports[ip] = append(a.reports[ip], r)
			}
		}
		delete(a.disputes, ip)
		return
	}
	for id := range d.reporters {
		if n := a.nodes[id]; n != nil && !n.Honeypot {
			n.contradicted++
			n.upheld++
			a.adjustLocked(n)
		}
	}
	d.reporters = map[string]bool{}
	d.held = nil
	a.recheckPublishedLocked(a.now())
}

// NodeInfo returns a copy of a node's state.
func (a *Aggregator) NodeInfo(id string) (Node, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n, ok := a.nodes[id]
	if !ok {
		return Node{}, false
	}
	return *n, true
}

// BenignList holds infrastructure that is never published: verified
// crawlers, CDNs, public resolvers, monitoring services and cloud health
// checks. It is maintained in the feed repository with review.
type BenignList struct {
	mu   sync.RWMutex
	nets []benignNet
}

type benignNet struct {
	p    netip.Prefix
	name string
}

// ParseBenign parses "CIDR name..." lines (# comments allowed).
func ParseBenign(text string) (*BenignList, error) {
	b := &BenignList{}
	for n, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		p, err := netip.ParsePrefix(f[0])
		if err != nil {
			a, aerr := netip.ParseAddr(f[0])
			if aerr != nil {
				return nil, fmt.Errorf("benign list line %d: invalid network %q", n+1, f[0])
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		name := "benign"
		if len(f) > 1 {
			name = strings.Join(f[1:], " ")
		}
		b.nets = append(b.nets, benignNet{p.Masked(), name})
	}
	return b, nil
}

// Match returns the name of the benign network containing ip, or "".
func (b *BenignList) Match(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, n := range b.nets {
		if n.p.Contains(a) {
			return n.name
		}
	}
	return ""
}

// Contains reports whether ip is benign.
func (b *BenignList) Contains(ip string) bool { return b.Match(ip) != "" }
