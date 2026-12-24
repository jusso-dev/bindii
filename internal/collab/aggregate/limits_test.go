package aggregate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/collab"
)

// Tests of what one party can take from the aggregator: memory, standing,
// or an address kept in or out of the feed.

func (n node) batch(t *testing.T, a *Aggregator, c *clock, id string, sigs []collab.Signal) error {
	t.Helper()
	b := &collab.Batch{BatchID: id, SentAt: c.t, Signals: sigs}
	if err := b.Sign(n.priv); err != nil {
		t.Fatal(err)
	}
	raw, _ := b.Marshal()
	_, err := a.Submit(raw)
	return err
}

// Batches without signals cost a node nothing, so they must not be
// remembered.
func TestReplayMapIsBounded(t *testing.T) {
	a, c := setup(t)
	n := newNode(t, a, 64500, false)
	// Batches without signals use no rate budget and no report capacity.
	pad := strings.Repeat("x", 1<<20)
	accepted := 0
	for i := 0; i < 64; i++ {
		if n.batch(t, a, c, fmt.Sprintf("%d%s", i, pad), nil) == nil {
			accepted++
		}
	}
	held := 0
	for k := range a.batches {
		held += len(k)
	}
	info, _ := a.NodeInfo(n.id)
	if held > 1<<20 {
		t.Fatalf("one new node made the service retain %d MiB in %d batch ids (hourly count %d, reports held %d)", held>>20, accepted, info.hourCount, a.reportCount())
	}
}

func TestHeldReportsCountTowardsCapacity(t *testing.T) {
	a, c := setup(t)
	a.cfg.MaxReports = 100
	for i := 0; i < 20; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		var sigs []collab.Signal
		for k := 0; k < 60; k++ { // one network: quarantined, reports held
			sigs = append(sigs, collab.Signal{IP: fmt.Sprintf("203.0.%d.%d", i, k+1), Evidence: collab.EvidenceDecoyHit, ObservedAt: c.t, Count: 1})
		}
		_ = n.batch(t, a, c, collab.NewBatchID(), sigs)
	}
	c.t = c.t.Add(30 * 24 * time.Hour) // far outside the 24h window
	a.Publish()
	held := 0
	for _, n := range a.nodes {
		held += len(n.held)
	}
	if total := a.reportCount() + held; total > a.cfg.MaxReports {
		t.Fatalf("aggregator holds %d reports a month later with MaxReports=%d", total, a.cfg.MaxReports)
	}
}

func TestRepublishingEarnsNothing(t *testing.T) {
	a, c := setup(t)
	var ids []string
	var honest []node
	for i := 0; i < 4; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		honest, ids = append(honest, n), append(ids, n.id)
	}
	mature(a, ids...)
	echo := newNode(t, a, 65100, false)
	const ip = "203.0.113.7"
	for _, n := range honest[:3] {
		_ = n.send(t, a, c, ip, collab.EvidenceDecoyHit)
	}
	if !published(a.Publish(), ip) {
		t.Fatal("setup: not published")
	}
	// The echo node copies the public feed.
	c.t = c.t.Add(time.Minute)
	_ = echo.send(t, a, c, ip, collab.EvidenceCanaryReuse)
	a.Publish()
	if info, _ := a.NodeInfo(echo.id); info.confirmed != 0 {
		t.Fatal("setup: echo credited while published")
	}
	// One reporter is revoked, so the entry is withdrawn, then another
	// honest node confirms the address and it is published again.
	a.Revoke(honest[0].id)
	a.Revoke(honest[1].id)
	_ = honest[3].send(t, a, c, ip, collab.EvidenceDecoyHit)
	if !published(a.Publish(), ip) {
		t.Fatal("setup: not re-published")
	}
	if info, _ := a.NodeInfo(echo.id); info.confirmed != 0 {
		t.Fatalf("copying the public feed earned %d confirmation(s) when the address was re-published", info.confirmed)
	}
}

// An established accomplice must not lift the limits on confirmations that
// rest on a honeypot, which an attacker can feed.
func TestHoneypotOrderRuleWithAccomplice(t *testing.T) {
	a, c := setup(t)
	hp := newNode(t, a, 64800, true)
	accomplice := newNode(t, a, 64801, false)
	mature(a, accomplice.id)
	late := newNode(t, a, 64802, false)
	for k := 0; k < 5; k++ { // addresses the attacker controls, in five networks
		ip := fmt.Sprintf("%d.0.113.9", 20+k)
		_ = hp.send(t, a, c, ip, collab.EvidenceCanaryReuse) // driven by the attacker
		c.t = c.t.Add(time.Minute)
		_ = accomplice.send(t, a, c, ip, collab.EvidenceCanaryReuse)
		_ = late.send(t, a, c, ip, collab.EvidenceCanaryReuse)
	}
	a.Publish()
	if info, _ := a.NodeInfo(late.id); info.confirmed != 0 {
		t.Fatalf("a new node reporting only after the honeypot earned %d confirmations in one day", info.confirmed)
	}
}

func TestBenignPenaltyOnceEver(t *testing.T) {
	a, c := setup(t)
	n := newNode(t, a, 64500, false)
	for day := 0; day < 12; day += 3 {
		_ = n.send(t, a, c, "66.249.66.1", collab.EvidenceDecoyHit)
		a.Publish()
		c.t = c.t.Add(72 * time.Hour)
	}
	if info, _ := a.NodeInfo(n.id); info.contradicted != 1 {
		t.Fatalf("one node, one benign address: penalised %d times, reputation %.2f", info.contradicted, info.Reputation)
	}
}

func TestDisputeCanonicalAddress(t *testing.T) {
	a, c := setup(t)
	var ids []string
	var nodes []node
	for i := 0; i < 3; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		nodes, ids = append(nodes, n), append(ids, n.id)
	}
	mature(a, ids...)
	for _, n := range nodes {
		_ = n.send(t, a, c, "2a00:1450:4001:81b::200e", collab.EvidenceDecoyHit)
	}
	if !published(a.Publish(), "2a00:1450:4001:81b::200e") {
		t.Fatal("setup")
	}
	a.Dispute("2A00:1450:4001:81B:0:0:0:200E", "owner complaint")
	if published(a.Publish(), "2a00:1450:4001:81b::200e") {
		t.Fatal("disputed address stays published when the dispute spells it differently")
	}
}

// Run with -race.
func TestRegisterRevokeRace(t *testing.T) {
	a, c := setup(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	r, _ := collab.NewRegistration(priv, "1", c.t)
	raw, _ := json.Marshal(r)
	n, err := a.RegisterSigned(raw, 64500)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_, _ = a.RegisterSigned(raw, 64500)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20000; i++ {
			a.Revoke(n.ID)
		}
	}()
	wg.Wait()
}
