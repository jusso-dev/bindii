package aggregate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/collab"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type node struct {
	priv ed25519.PrivateKey
	id   string
}

func newNode(t *testing.T, a *Aggregator, asn uint32, honeypot bool) node {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	n := a.Register(pub, asn, honeypot)
	return node{priv, n.ID}
}

func (n node) send(t *testing.T, a *Aggregator, c *clock, ip string, ev collab.Evidence) error {
	t.Helper()
	b := &collab.Batch{BatchID: collab.NewBatchID(), SentAt: c.t, Signals: []collab.Signal{
		{IP: ip, Evidence: ev, Scenario: "bindii/agentic-probe-mutate-retry", ObservedAt: c.t, Count: 3}}}
	if err := b.Sign(n.priv); err != nil {
		t.Fatal(err)
	}
	raw, _ := b.Marshal()
	_, err := a.Submit(raw)
	return err
}

func published(es []Entry, ip string) bool {
	for _, e := range es {
		if e.IP == ip {
			return true
		}
	}
	return false
}

const googlebot = "66.249.66.0/24 googlebot\n1.1.1.0/24 cloudflare-dns\n"

func setup(t *testing.T) (*Aggregator, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	benign, err := ParseBenign(googlebot)
	if err != nil {
		t.Fatal(err)
	}
	return New(DefaultConfig(), benign, c.now), c
}

// mature gives nodes established reputation (age and confirmations).
func mature(a *Aggregator, ids ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range ids {
		n := a.nodes[id]
		n.RegisteredAt = n.RegisteredAt.Add(-120 * 24 * time.Hour)
		n.confirmed = 40
		a.adjustLocked(n)
	}
}

func TestHonestConsensusIsPublished(t *testing.T) {
	a, c := setup(t)
	var ids []string
	var nodes []node
	for i := 0; i < 3; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		nodes = append(nodes, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	for _, n := range nodes {
		if err := n.send(t, a, c, "203.0.113.7", collab.EvidenceDecoyHit); err != nil {
			t.Fatal(err)
		}
	}
	es := a.Publish()
	if !published(es, "203.0.113.7") {
		t.Fatalf("honest consensus not published: %+v", es)
	}
	// Expiry: not reconfirmed within the TTL, it drops out.
	c.t = c.t.Add(49 * time.Hour)
	if published(a.Publish(), "203.0.113.7") {
		t.Fatal("entry did not expire")
	}
}

func TestSingleMaliciousReporterCannotPublish(t *testing.T) {
	a, c := setup(t)
	evil := newNode(t, a, 64999, false)
	mature(a, evil.id)
	for i := 0; i < 20; i++ {
		_ = evil.send(t, a, c, "198.51.100.9", collab.EvidenceCanaryReuse)
	}
	if published(a.Publish(), "198.51.100.9") {
		t.Fatal("a single reporter reached quorum")
	}
}

func TestNewNodesCannotReachQuorumAlone(t *testing.T) {
	a, c := setup(t)
	for i := 0; i < 5; i++ {
		n := newNode(t, a, uint32(64600+i*7), false) // distinct networks, but new
		_ = n.send(t, a, c, "198.51.100.10", collab.EvidenceDecoyHit)
	}
	if published(a.Publish(), "198.51.100.10") {
		t.Fatal("five brand new nodes reached quorum (combined reputation too low)")
	}
}

func TestSybilClusterIsQuarantined(t *testing.T) {
	a, c := setup(t)
	var sybils []node
	for i := 0; i < 12; i++ {
		sybils = append(sybils, newNode(t, a, uint32(65000+i), false)) // registered together
	}
	// Even if reputations were somehow raised slightly, the cluster
	// reporting the same targets is quarantined.
	for _, s := range sybils {
		for _, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
			_ = s.send(t, a, c, ip, collab.EvidenceDecoyHit)
		}
	}
	es := a.Publish()
	for _, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		if published(es, ip) {
			t.Fatalf("sybil target %s published", ip)
		}
	}
	info, _ := a.NodeInfo(sybils[0].id)
	if info.Quarantined == "" {
		t.Fatal("sybil cluster not quarantined")
	}
	if err := sybils[0].send(t, a, c, "192.0.2.10", collab.EvidenceDecoyHit); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("quarantined node still accepted: %v", err)
	}
}

func TestFalseFlagAgainstSearchEngineIsNeverPublished(t *testing.T) {
	a, c := setup(t)
	var ids []string
	var nodes []node
	for i := 0; i < 5; i++ {
		n := newNode(t, a, uint32(64700+i), false)
		nodes = append(nodes, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	before, _ := a.NodeInfo(nodes[0].id)
	for _, n := range nodes {
		_ = n.send(t, a, c, "66.249.66.1", collab.EvidenceCanaryReuse)
	}
	if published(a.Publish(), "66.249.66.1") {
		t.Fatal("googlebot published")
	}
	after, _ := a.NodeInfo(nodes[0].id)
	if after.Reputation >= before.Reputation {
		t.Fatalf("reporting benign infrastructure did not cost reputation: %.2f -> %.2f", before.Reputation, after.Reputation)
	}
}

func TestHoneypotConfirmation(t *testing.T) {
	a, c := setup(t)
	hp := newNode(t, a, 64800, true)
	n := newNode(t, a, 64801, false)
	mature(a, n.id)
	_ = hp.send(t, a, c, "203.0.113.50", collab.EvidenceDecoyHit)
	_ = n.send(t, a, c, "203.0.113.50", collab.EvidenceDecoyHit)
	es := a.Publish()
	if !published(es, "203.0.113.50") {
		t.Fatalf("honeypot plus one reporter not published: %+v", es)
	}
	for _, e := range es {
		if e.IP == "203.0.113.50" && !e.Confirmed {
			t.Fatal("honeypot confirmation not marked")
		}
	}
}

func TestSameNetworkCountsOnce(t *testing.T) {
	a, c := setup(t)
	var ids []string
	var nodes []node
	for i := 0; i < 4; i++ {
		n := newNode(t, a, 64900, false) // all in one network
		nodes = append(nodes, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	// Spread registration so this is not a Sybil cluster.
	a.mu.Lock()
	for i, id := range ids {
		a.nodes[id].RegisteredAt = a.nodes[id].RegisteredAt.Add(-time.Duration(i*48) * time.Hour)
	}
	a.mu.Unlock()
	for _, n := range nodes {
		_ = n.send(t, a, c, "203.0.113.60", collab.EvidenceDecoyHit)
	}
	if published(a.Publish(), "203.0.113.60") {
		t.Fatal("nodes in one network counted as independent")
	}
}

func TestReputationConfirmationsAndContradictions(t *testing.T) {
	a, _ := setup(t)
	n := newNode(t, a, 64500, false)
	start, _ := a.NodeInfo(n.id)
	if start.Reputation != 0.2 {
		t.Fatalf("initial reputation %.2f", start.Reputation)
	}
	a.mu.Lock()
	a.nodes[n.id].confirmed = 25
	a.adjustLocked(a.nodes[n.id])
	a.mu.Unlock()
	up, _ := a.NodeInfo(n.id)
	if up.Reputation <= start.Reputation {
		t.Fatal("confirmations did not raise reputation")
	}
	a.Contradict(n.id)
	a.Contradict(n.id)
	down, _ := a.NodeInfo(n.id)
	if down.Reputation >= up.Reputation {
		t.Fatal("contradictions did not lower reputation")
	}
}

func TestReplayStaleAndSignature(t *testing.T) {
	a, c := setup(t)
	n := newNode(t, a, 64500, false)
	b := &collab.Batch{BatchID: "b_fixed", SentAt: c.t, Signals: []collab.Signal{{IP: "203.0.113.1", Evidence: collab.EvidenceDecoyHit, ObservedAt: c.t, Count: 1}}}
	_ = b.Sign(n.priv)
	raw, _ := b.Marshal()
	if _, err := a.Submit(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Submit(raw); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
	old := &collab.Batch{BatchID: "b_old", SentAt: c.t.Add(-2 * time.Hour), Signals: b.Signals}
	_ = old.Sign(n.priv)
	raw, _ = old.Marshal()
	if _, err := a.Submit(raw); !errors.Is(err, ErrStale) {
		t.Fatalf("stale: %v", err)
	}
	// Tampered after signing.
	tb := &collab.Batch{BatchID: "b_t", SentAt: c.t, Signals: b.Signals}
	_ = tb.Sign(n.priv)
	tb.Signals = []collab.Signal{{IP: "203.0.113.99", Evidence: collab.EvidenceCanaryReuse, ObservedAt: c.t, Count: 1}}
	raw, _ = tb.Marshal()
	if _, err := a.Submit(raw); err == nil {
		t.Fatal("tampered batch accepted")
	}
	// Unknown and revoked nodes.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_ = pub
	ub := &collab.Batch{BatchID: "b_u", SentAt: c.t, Signals: b.Signals}
	_ = ub.Sign(priv)
	raw, _ = ub.Marshal()
	if _, err := a.Submit(raw); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("unknown node: %v", err)
	}
	a.Revoke(n.id)
	nb := &collab.Batch{BatchID: "b_r", SentAt: c.t, Signals: b.Signals}
	_ = nb.Sign(n.priv)
	raw, _ = nb.Marshal()
	if _, err := a.Submit(raw); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("revoked node: %v", err)
	}
}

func TestRateLimitAndAnomaly(t *testing.T) {
	a, c := setup(t)
	a.cfg.MaxPerHour = 10
	n := newNode(t, a, 64500, false)
	var sigs []collab.Signal
	for i := 0; i < 20; i++ {
		sigs = append(sigs, collab.Signal{IP: fmt.Sprintf("203.0.113.%d", i+1), Evidence: collab.EvidenceDecoyHit, ObservedAt: c.t, Count: 1})
	}
	b := &collab.Batch{BatchID: collab.NewBatchID(), SentAt: c.t, Signals: sigs}
	_ = b.Sign(n.priv)
	raw, _ := b.Marshal()
	acc, err := a.Submit(raw)
	if acc != 0 || !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate limit: %d %v", acc, err)
	}
	// The batch id was not consumed: a smaller batch, or the same one
	// after the hour, is accepted.
	c.t = c.t.Add(61 * time.Minute)
	b.SentAt = c.t
	for i := range b.Signals[:10] {
		b.Signals[i].ObservedAt = c.t
	}
	b.Signals = b.Signals[:10]
	_ = b.Sign(n.priv)
	raw, _ = b.Marshal()
	if acc, err := a.Submit(raw); acc != 10 || err != nil {
		t.Fatalf("resend after rate limit: %d %v", acc, err)
	}
	// Anomaly: reports concentrated on one target ASN quarantine the node.
	a2, c2 := setup(t)
	a2.cfg.AnomalyMin = 10
	m := newNode(t, a2, 64501, false)
	var s2 []collab.Signal
	for i := 0; i < 12; i++ {
		// No ASN claimed: the service groups targets itself.
		s2 = append(s2, collab.Signal{IP: fmt.Sprintf("198.51.100.%d", i+1), Evidence: collab.EvidenceDecoyHit, ObservedAt: c2.t, Count: 1})
	}
	b2 := &collab.Batch{BatchID: collab.NewBatchID(), SentAt: c2.t, Signals: s2}
	_ = b2.Sign(m.priv)
	raw, _ = b2.Marshal()
	if _, err := a2.Submit(raw); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("quarantining batch reported as accepted: %v", err)
	}
	if info, _ := a2.NodeInfo(m.id); info.Quarantined == "" {
		t.Fatal("campaign against one ASN not quarantined")
	}
	a2.Release(m.id)
	if info, _ := a2.NodeInfo(m.id); info.Quarantined != "" {
		t.Fatal("release after review did not lift the quarantine")
	}
}

// An honest node whose attackers have always come from one cloud is not
// quarantined: the anomaly is a sudden change, measured over a window,
// using the service's own view of the target network.
func TestAnomalyIsSuddenNotLifetime(t *testing.T) {
	a, c := setup(t)
	a.cfg.AnomalyMin = 10
	a.cfg.TargetASN = func(p netip.Addr) uint32 { return 64000 + uint32(p.As4()[1]) }
	n := newNode(t, a, 64501, false)
	submit := func(net byte, k, distinct int) error {
		var sigs []collab.Signal
		for i := 0; i < k; i++ {
			d := i % distinct
			// The node claims a random ASN: the service ignores it.
			sigs = append(sigs, collab.Signal{IP: fmt.Sprintf("203.%d.%d.%d", net, d/250, d%250+1), ASN: uint32(1000 + i),
				Evidence: collab.EvidenceDecoyHit, ObservedAt: c.t.Add(-time.Duration(i) * time.Minute), Count: 1})
		}
		b := &collab.Batch{BatchID: collab.NewBatchID(), SentAt: c.t, Signals: sigs}
		_ = b.Sign(n.priv)
		raw, _ := b.Marshal()
		_, err := a.Submit(raw)
		return err
	}
	// A mixed baseline in small batches (below the check), spread out.
	for day := 0; day < 3; day++ {
		for net := byte(1); net <= 4; net++ {
			if err := submit(net, 3, 3); err != nil {
				t.Fatal(err)
			}
		}
		c.t = c.t.Add(24 * time.Hour)
	}
	// One persistent attacker, reported every minute, is not a campaign.
	for day := 0; day < 3; day++ {
		if err := submit(2, 40, 2); err != nil {
			t.Fatalf("steady reporting quarantined: %v", err)
		}
		c.t = c.t.Add(24 * time.Hour)
	}
	// A sudden switch to a network the node never reported is flagged,
	// whatever ASN the node claims in its signals.
	if err := submit(77, 12, 12); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("sudden targeting not flagged: %v", err)
	}
	// Its reports are held, and restored on release.
	a.Release(n.id)
	a.mu.Lock()
	held := len(a.reports["203.77.0.1"])
	a.mu.Unlock()
	if held != 1 {
		t.Fatalf("held reports not restored on release: %d", held)
	}
}

// Publishing an address credits its reporters once; re-publishing, and
// echoing addresses already in the public feed, earns nothing.
func TestConfirmationsCannotBeFarmed(t *testing.T) {
	a, c := setup(t)
	hp := newNode(t, a, 64800, true)
	var honest []node
	var ids []string
	for i := 0; i < 3; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		honest = append(honest, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	start, _ := a.NodeInfo(ids[0])
	// Farmers: new nodes on distinct networks, registered days apart.
	var farmers []node
	for i := 0; i < 3; i++ {
		f := newNode(t, a, uint32(65100+i), false)
		a.mu.Lock()
		a.nodes[f.id].RegisteredAt = c.t.Add(-time.Duration(i+1) * 72 * time.Hour)
		a.mu.Unlock()
		farmers = append(farmers, f)
	}
	for k := 0; k < 30; k++ {
		ip := fmt.Sprintf("203.0.113.%d", k+1)
		_ = hp.send(t, a, c, ip, collab.EvidenceCanaryReuse)
		for _, n := range honest {
			_ = n.send(t, a, c, ip, collab.EvidenceDecoyHit)
		}
		a.Publish()
		// Farmers echo the public entry afterwards, then Publish runs
		// many more times.
		for _, f := range farmers {
			_ = f.send(t, a, c, ip, collab.EvidenceCanaryReuse)
		}
		for r := 0; r < 5; r++ {
			a.Publish()
		}
		c.t = c.t.Add(10 * time.Minute)
	}
	for _, f := range farmers {
		info, _ := a.NodeInfo(f.id)
		if info.Reputation > 0.3 {
			t.Fatalf("farmer reached reputation %.2f by echoing the public feed", info.Reputation)
		}
	}
	// So together they still cannot publish an innocent address.
	for _, f := range farmers {
		_ = f.send(t, a, c, "192.0.2.200", collab.EvidenceCanaryReuse)
	}
	if published(a.Publish(), "192.0.2.200") {
		t.Fatal("farmers reached quorum against an innocent address")
	}
	// Honest reporters were credited, but only once per address and
	// within the daily budget.
	info, _ := a.NodeInfo(honest[0].id)
	if got := info.confirmed - start.confirmed; got < 1 || got > a.cfg.ConfirmPerDay {
		t.Fatalf("honest node earned %d confirmations (one target network)", got)
	}
}

// A revoked or quarantined contributor withdraws the entries that no
// longer reach quorum without it.
func TestRevocationWithdrawsEntries(t *testing.T) {
	a, c := setup(t)
	var nodes []node
	var ids []string
	for i := 0; i < 3; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		nodes = append(nodes, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	for _, n := range nodes {
		_ = n.send(t, a, c, "203.0.113.80", collab.EvidenceDecoyHit)
	}
	if !published(a.Publish(), "203.0.113.80") {
		t.Fatal("not published")
	}
	a.Revoke(nodes[0].id)
	if published(a.Publish(), "203.0.113.80") {
		t.Fatal("entry kept after a contributor's key was revoked")
	}
	var removed bool
	for _, ch := range a.Changelog(time.Time{}) {
		if ch.IP == "203.0.113.80" && ch.Op == "removed" {
			removed = true
		}
	}
	if !removed {
		t.Fatalf("withdrawal not in the changelog: %+v", a.Changelog(time.Time{}))
	}
}

// Nodes with unknown networks share one independence bucket.
func TestUnknownNetworksAreNotIndependent(t *testing.T) {
	a, c := setup(t)
	var ids []string
	var nodes []node
	for i := 0; i < 4; i++ {
		n := newNode(t, a, 0, false)
		nodes = append(nodes, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	for _, n := range nodes {
		_ = n.send(t, a, c, "203.0.113.90", collab.EvidenceCanaryReuse)
	}
	if published(a.Publish(), "203.0.113.90") {
		t.Fatal("unattributed nodes counted as independent")
	}
}

// A Sybil cluster padding its reports with unique addresses, with
// registrations straddling a window boundary, is still caught.
func TestSybilPaddingAndStraddling(t *testing.T) {
	a, c := setup(t)
	base := c.t
	var sybils []node
	for i, off := range []int{0, 40, 70, 100} {
		s := newNode(t, a, uint32(65200+i), false)
		a.mu.Lock()
		a.nodes[s.id].RegisteredAt = base.Add(time.Duration(off) * time.Minute)
		a.mu.Unlock()
		sybils = append(sybils, s)
	}
	for i, s := range sybils[1:] {
		for _, ip := range []string{"192.0.2.20", "192.0.2.21", "192.0.2.22"} {
			_ = s.send(t, a, c, ip, collab.EvidenceDecoyHit)
		}
		for k := 0; k < 20; k++ { // padding
			_ = s.send(t, a, c, fmt.Sprintf("198.51.%d.%d", 10+i, k+1), collab.EvidenceDecoyHit)
		}
	}
	a.Publish()
	for _, s := range sybils[1:] {
		if info, _ := a.NodeInfo(s.id); info.Quarantined == "" {
			t.Fatal("padded, straddling Sybil cluster not quarantined")
		}
	}
	if info, _ := a.NodeInfo(sybils[0].id); info.Quarantined != "" {
		t.Fatal("a node that reported nothing in common was quarantined")
	}
}

func TestSignedRegistration(t *testing.T) {
	a, c := setup(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	r, err := collab.NewRegistration(priv, "1.0.0", c.t)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	n, err := a.RegisterSigned(raw, 64500)
	if err != nil || n.Reputation != a.cfg.InitialRep {
		t.Fatalf("register: %v", err)
	}
	// Tampered key, and a stale registration, are refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	r2, _ := collab.NewRegistration(other, "1.0.0", c.t)
	r2.PublicKey = r.PublicKey
	raw, _ = json.Marshal(r2)
	if _, err := a.RegisterSigned(raw, 64500); err == nil {
		t.Fatal("registration with a mismatched key accepted")
	}
	old, _ := collab.NewRegistration(other, "1.0.0", c.t.Add(-time.Hour))
	raw, _ = json.Marshal(old)
	if _, err := a.RegisterSigned(raw, 64500); err == nil {
		t.Fatal("stale registration accepted")
	}
}

func TestDispute(t *testing.T) {
	a, c := setup(t)
	var ids []string
	var nodes []node
	for i := 0; i < 3; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		nodes = append(nodes, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	for _, n := range nodes {
		_ = n.send(t, a, c, "203.0.113.70", collab.EvidenceDecoyHit)
	}
	if !published(a.Publish(), "203.0.113.70") {
		t.Fatal("not published")
	}
	before, _ := a.NodeInfo(nodes[0].id)
	a.Dispute("203.0.113.70", "operator owns this address")
	if published(a.Publish(), "203.0.113.70") {
		t.Fatal("disputed entry still published")
	}
	if mid, _ := a.NodeInfo(nodes[0].id); mid.Reputation != before.Reputation {
		t.Fatal("reporters penalised before the dispute was resolved")
	}
	for _, n := range nodes {
		_ = n.send(t, a, c, "203.0.113.70", collab.EvidenceDecoyHit)
	}
	if published(a.Publish(), "203.0.113.70") {
		t.Fatal("disputed entry republished before the dispute was cleared")
	}
	a.ResolveDispute("203.0.113.70", true)
	if after, _ := a.NodeInfo(nodes[0].id); after.Reputation >= before.Reputation {
		t.Fatal("upheld dispute did not cost reputation")
	}
	// A rejected dispute lifts the suppression without penalty.
	a.Dispute("203.0.113.71", "mistaken")
	a.ResolveDispute("203.0.113.71", false)
	if _, open := a.disputes["203.0.113.71"]; open {
		t.Fatal("rejected dispute still suppressing")
	}
}

// Any number of new keys in distinct networks share one quorum seat, and
// waiting does not give a key standing.
func TestFreshKeysShareOneSeat(t *testing.T) {
	a, c := setup(t)
	var nodes []node
	for i := 0; i < 8; i++ {
		n := newNode(t, a, uint32(65300+i), false)
		a.mu.Lock()
		a.nodes[n.id].RegisteredAt = c.t.Add(-time.Duration(i+1) * 100 * 24 * time.Hour) // old, spread out
		a.mu.Unlock()
		nodes = append(nodes, n)
	}
	for _, n := range nodes {
		_ = n.send(t, a, c, "192.0.2.150", collab.EvidenceCanaryReuse)
	}
	if published(a.Publish(), "192.0.2.150") {
		t.Fatal("eight unestablished keys reached quorum")
	}
	if info, _ := a.NodeInfo(nodes[7].id); info.Reputation > a.cfg.InitialRep {
		t.Fatalf("age alone raised reputation to %.2f", info.Reputation)
	}
}

// Honest new nodes registered together that report the same common
// scanners (also seen by established nodes) are not Sybils, and a
// released node stays released.
func TestHonestLaunchIsNotSybil(t *testing.T) {
	a, c := setup(t)
	var vets []string
	for i := 0; i < 2; i++ {
		v := newNode(t, a, uint32(64400+i), false)
		vets = append(vets, v.id)
		for k := 0; k < 5; k++ {
			_ = v.send(t, a, c, fmt.Sprintf("203.0.113.%d", 200+k), collab.EvidenceDecoyHit)
		}
	}
	mature(a, vets...)
	var fresh []node
	for i := 0; i < 5; i++ {
		n := newNode(t, a, uint32(65400+i), false) // all registered at launch
		fresh = append(fresh, n)
		for k := 0; k < 5; k++ {
			_ = n.send(t, a, c, fmt.Sprintf("203.0.113.%d", 200+k), collab.EvidenceDecoyHit)
		}
	}
	a.Publish()
	for _, n := range fresh {
		if info, _ := a.NodeInfo(n.id); info.Quarantined != "" {
			t.Fatalf("honest launch node quarantined: %s", info.Quarantined)
		}
	}
	// Some of them earned standing by reporting before publication.
	if info, _ := a.NodeInfo(fresh[0].id); info.confirmed == 0 {
		t.Fatal("honest new node earned no confirmation")
	}

	// A released Sybil suspect is not re-linked on the next Publish.
	b, bc := setup(t)
	var sus []node
	for i := 0; i < 3; i++ {
		sus = append(sus, newNode(t, b, uint32(65500+i), false))
	}
	for _, s := range sus {
		for k := 0; k < 3; k++ {
			_ = s.send(t, b, bc, fmt.Sprintf("192.0.2.%d", 30+k), collab.EvidenceDecoyHit)
		}
	}
	b.Publish()
	if info, _ := b.NodeInfo(sus[0].id); info.Quarantined == "" {
		t.Fatal("uncorroborated cluster not quarantined")
	}
	for _, s := range sus {
		b.Release(s.id)
	}
	b.Publish()
	if info, _ := b.NodeInfo(sus[0].id); info.Quarantined != "" {
		t.Fatal("released node re-quarantined on the next Publish")
	}
}

// A node that reports an address only after a honeypot did earns no
// confirmation when quorum relied on the honeypot rule.
func TestHoneypotPathCannotBeFarmed(t *testing.T) {
	a, c := setup(t)
	hp := newNode(t, a, 64800, true)
	early := newNode(t, a, 64801, false)
	late := newNode(t, a, 64802, false)
	// early reports first; the honeypot confirms; late echoes the
	// honeypot (rented addresses fed to it), before Publish.
	_ = early.send(t, a, c, "203.0.113.120", collab.EvidenceCanaryReuse)
	c.t = c.t.Add(time.Minute)
	_ = hp.send(t, a, c, "203.0.113.120", collab.EvidenceCanaryReuse)
	_ = hp.send(t, a, c, "203.0.113.121", collab.EvidenceCanaryReuse)
	c.t = c.t.Add(time.Minute)
	_ = late.send(t, a, c, "203.0.113.121", collab.EvidenceCanaryReuse)
	es := a.Publish()
	if !published(es, "203.0.113.120") || !published(es, "203.0.113.121") {
		t.Fatalf("honeypot quorum not published: %+v", es)
	}
	if info, _ := a.NodeInfo(early.id); info.confirmed != 1 {
		t.Fatalf("early reporter confirmations: %d", info.confirmed)
	}
	if info, _ := a.NodeInfo(late.id); info.confirmed != 0 {
		t.Fatal("reporting after the honeypot earned a confirmation")
	}
}

// Benign reports cost reputation once per node and address, however
// many times the address is re-reported.
func TestBenignPenaltyOnce(t *testing.T) {
	a, c := setup(t)
	n := newNode(t, a, 64500, false)
	mature(a, n.id)
	before, _ := a.NodeInfo(n.id)
	for i := 0; i < 5; i++ {
		_ = n.send(t, a, c, "66.249.66.1", collab.EvidenceDecoyHit)
		a.Publish()
		c.t = c.t.Add(10 * time.Minute)
	}
	after, _ := a.NodeInfo(n.id)
	if after.contradicted-before.contradicted != 1 {
		t.Fatalf("benign penalty applied %d times", after.contradicted-before.contradicted)
	}
}

// One honeypot plus one new node publishes decoy evidence (a honeypot hit
// is verified by construction), but credit through the honeypot rule is
// capped at one a day, whatever order the reports arrive in.
func TestHoneypotBootstrapAndCreditCap(t *testing.T) {
	a, c := setup(t)
	hp := newNode(t, a, 64800, true)
	n := newNode(t, a, 64801, false)
	for k := 0; k < 5; k++ {
		ip := fmt.Sprintf("%d.0.113.9", 20+k)            // distinct target networks
		_ = n.send(t, a, c, ip, collab.EvidenceDecoyHit) // node first, then the honeypot
		c.t = c.t.Add(time.Minute)
		_ = hp.send(t, a, c, ip, collab.EvidenceDecoyHit)
	}
	es := a.Publish()
	if len(es) != 5 {
		t.Fatalf("honeypot decoy plus a new node did not publish: %+v", es)
	}
	if info, _ := a.NodeInfo(n.id); info.confirmed != 1 {
		t.Fatalf("honeypot-path confirmations in a day: %d", info.confirmed)
	}
}

// Honest nodes registered together, with only honeypots for
// corroboration (no veterans), are not quarantined for reporting the
// scanners the honeypots also saw.
func TestHonestLaunchWithHoneypotsOnly(t *testing.T) {
	a, c := setup(t)
	hp := newNode(t, a, 64800, true)
	var fresh []node
	for i := 0; i < 5; i++ {
		fresh = append(fresh, newNode(t, a, uint32(65600+i), false))
	}
	for k := 0; k < 4; k++ {
		ip := fmt.Sprintf("203.0.113.%d", 210+k)
		_ = hp.send(t, a, c, ip, collab.EvidenceDecoyHit)
		for _, n := range fresh {
			_ = n.send(t, a, c, ip, collab.EvidenceDecoyHit)
		}
	}
	a.Publish()
	for _, n := range fresh {
		if info, _ := a.NodeInfo(n.id); info.Quarantined != "" {
			t.Fatalf("honest launch node quarantined: %s", info.Quarantined)
		}
	}
}

// A node with no remaining standing is not counted as a reporter.
func TestZeroReputationIsNotAReporter(t *testing.T) {
	a, c := setup(t)
	var ids []string
	var nodes []node
	for i := 0; i < 3; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		nodes = append(nodes, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	a.mu.Lock()
	a.nodes[ids[2]].contradicted = 20
	a.adjustLocked(a.nodes[ids[2]])
	a.mu.Unlock()
	for _, n := range nodes {
		_ = n.send(t, a, c, "203.0.113.140", collab.EvidenceCanaryReuse)
	}
	if published(a.Publish(), "203.0.113.140") {
		t.Fatal("a zero-reputation node completed a quorum")
	}
}

// A behavioural score on a honeypot is weighted as usual: with one new
// node claiming a canary hit it does not reach the honeypot quorum.
func TestHoneypotScoreIsNotABypass(t *testing.T) {
	a, c := setup(t)
	hp := newNode(t, a, 64800, true)
	n := newNode(t, a, 64801, false)
	_ = hp.send(t, a, c, "203.0.113.150", collab.EvidenceScoreThreshold)
	_ = n.send(t, a, c, "203.0.113.150", collab.EvidenceCanaryReuse)
	if published(a.Publish(), "203.0.113.150") {
		t.Fatal("honeypot behavioural score plus a fresh claim published")
	}
}

// A rejected dispute restores the address's reports; an upheld one
// halves the reporters' remaining reputation.
func TestDisputeRestoreAndHalving(t *testing.T) {
	a, c := setup(t)
	var nodes []node
	var ids []string
	for i := 0; i < 3; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		nodes = append(nodes, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	for _, n := range nodes {
		_ = n.send(t, a, c, "203.0.113.160", collab.EvidenceDecoyHit)
		_ = n.send(t, a, c, "203.0.113.161", collab.EvidenceDecoyHit)
	}
	a.Publish()
	a.Dispute("203.0.113.160", "mistaken")
	a.ResolveDispute("203.0.113.160", false)
	if !published(a.Publish(), "203.0.113.160") {
		t.Fatal("rejected dispute did not restore the entry")
	}
	before, _ := a.NodeInfo(ids[0])
	a.Dispute("203.0.113.161", "operator owns it")
	a.ResolveDispute("203.0.113.161", true)
	after, _ := a.NodeInfo(ids[0])
	if after.Reputation > (before.Reputation-0.1)/2+1e-9 {
		t.Fatalf("upheld dispute: %.3f -> %.3f", before.Reputation, after.Reputation)
	}
}

// Release from an anomaly quarantine does not exempt a node from the
// Sybil check.
func TestAnomalyReleaseKeepsSybilCheck(t *testing.T) {
	a, _ := setup(t)
	n := newNode(t, a, 64501, false)
	a.mu.Lock()
	a.quarantineLocked(a.nodes[n.id], "test anomaly", a.now())
	a.mu.Unlock()
	a.Release(n.id)
	if info, _ := a.NodeInfo(n.id); info.released {
		t.Fatal("anomaly release exempted the node from Sybil checks")
	}
}

// A honeypot behavioural score does not open the honeypot quorum, even
// with an established co-reporter.
func TestHoneypotScoreDoesNotOpenShortcut(t *testing.T) {
	a, c := setup(t)
	hp := newNode(t, a, 64800, true)
	n := newNode(t, a, 64801, false)
	mature(a, n.id)
	_ = hp.send(t, a, c, "203.0.113.170", collab.EvidenceScoreThreshold)
	_ = n.send(t, a, c, "203.0.113.170", collab.EvidenceCanaryReuse)
	if published(a.Publish(), "203.0.113.170") {
		t.Fatal("honeypot behavioural score opened the two-reporter quorum")
	}
}
