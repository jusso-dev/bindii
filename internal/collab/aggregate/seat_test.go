package aggregate

import (
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/collab"
)

// Nodes of one network share a seat. A new node must not be able to turn the
// seat of an established one into that of a newcomer: whoever wants to keep an
// address off the feed could register next to those who report it.
func TestNewNodeCannotTakeAnEstablishedSeat(t *testing.T) {
	const ip = "203.0.113.50"
	for name, joined := range map[string]bool{"established reporters only": false, "with a new node in each network": true} {
		a, c := setup(t)
		for i := range 6 {
			asn := uint32(64500 + i)
			n := newNode(t, a, asn, false)
			a.mu.Lock()
			x := a.nodes[n.id]
			x.RegisteredAt = x.RegisteredAt.Add(-15 * 24 * time.Hour)
			x.confirmed = a.cfg.Established
			a.adjustLocked(x)
			a.mu.Unlock()
			if err := n.send(t, a, c, ip, collab.EvidenceScoreThreshold); err != nil {
				t.Fatal(err)
			}
			if joined {
				c.t = c.t.Add(2 * time.Hour) // apart, or they would be a cluster
				if err := newNode(t, a, asn, false).send(t, a, c, ip, collab.EvidenceCanaryReuse); err != nil {
					t.Fatal(err)
				}
			}
		}
		votes := map[string]collab.Evidence{}
		for _, r := range a.reports[ip] {
			votes[r.node] = r.evidence
		}
		if reporters, weight, _ := a.tally(votes); reporters != 6 {
			t.Errorf("%s: %d reporters with weight %.2f, want 6", name, reporters, weight)
		}
	}
}

// Reports add up. One more must not take an address off the feed.
func TestAFurtherReportNeverHidesAnAddress(t *testing.T) {
	const ip = "203.0.113.50"
	for name, second := range map[string]bool{"honeypot and a new node": false, "and an established node next to the new one": true} {
		a, c := setup(t)
		if err := newNode(t, a, 64500, true).send(t, a, c, ip, collab.EvidenceDecoyHit); err != nil {
			t.Fatal(err)
		}
		if err := newNode(t, a, 64501, false).send(t, a, c, ip, collab.EvidenceCanaryReuse); err != nil {
			t.Fatal(err)
		}
		if second {
			est := newNode(t, a, 64501, false) // the same network, and once contradicted
			a.mu.Lock()
			x := a.nodes[est.id]
			x.RegisteredAt = x.RegisteredAt.Add(-15 * 24 * time.Hour)
			x.confirmed, x.contradicted = a.cfg.Established, 1
			a.adjustLocked(x)
			ok := a.established(x)
			a.mu.Unlock()
			if !ok {
				t.Fatal("not established")
			}
			if err := est.send(t, a, c, ip, collab.EvidenceScoreThreshold); err != nil {
				t.Fatal(err)
			}
		}
		if !published(a.Publish(), ip) {
			t.Errorf("%s: not published", name)
		}
	}
}
