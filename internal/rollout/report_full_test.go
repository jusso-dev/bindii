package rollout

import (
	"net/netip"
	"testing"
	"time"
)

// A scan from more addresses than are remembered, in the days before enforcement is
// switched on, must not hide the visitors who would have been stopped by mistake.
func TestReportKeepsRoomForVisitors(t *testing.T) {
	now := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	r := NewReporter(now)
	scanner := func(i int) netip.Addr {
		return netip.AddrFrom4([4]byte{100, byte(i >> 16), byte(i >> 8), byte(i)}) // #nosec G115 -- bytes of a counter
	}
	visit := func(ip string, at time.Time) {
		a := netip.MustParseAddr(ip)
		r.Record(Observation{Time: at, IP: a, Outcome: "shadow", Action: "tarpit"})
		for i := range 20 {
			r.Clean(a, at.Add(time.Duration(1+i)*10*time.Second))
		}
	}
	visit("192.0.2.1", now)
	const scanners = maxFlagged + 5000
	for i := range scanners {
		r.Record(Observation{Time: now.Add(time.Hour + time.Duration(i)*time.Second/5), IP: scanner(i), Outcome: "shadow", Action: "tarpit"})
	}
	visit("192.0.2.2", now.Add(5*time.Hour))
	rep := r.Snapshot(now.Add(6 * time.Hour))
	if rep.PossibleFalsePositives != 2 {
		t.Errorf("%d possible false positives, want 2: %v", rep.PossibleFalsePositives, rep.FalsePositives)
	}
	if rep.FlaggedClients != scanners+2 {
		t.Errorf("%d flagged clients, want %d", rep.FlaggedClients, scanners+2)
	}
	if n := r.nflagged.Load(); n > maxFlagged {
		t.Errorf("%d are remembered", n)
	}
}
