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
		at := now.Add(time.Hour + time.Duration(i)*time.Second/5)
		r.Record(Observation{Time: at, IP: scanner(i), Outcome: "shadow", Action: "tarpit"})
		if i%2 == 0 { // one page that is there makes no visitor
			r.Clean(scanner(i), at.Add(time.Second))
		}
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

// Who makes room: nobody who may still turn out to be a visitor.
func TestReportForgetsOnlyWhoIsQuiet(t *testing.T) {
	now := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		first, last, seen time.Duration // ago
		clean             uint64
		want              bool
	}{
		"flagged a moment ago":                    {time.Minute, time.Minute, 0, 0, false},
		"flagged for long, and again just now":    {5 * time.Hour, time.Minute, 0, 0, false},
		"nothing since":                           {5 * time.Hour, 11 * time.Minute, 0, 0, true},
		"a few pages since":                       {5 * time.Hour, 59 * time.Minute, 58 * time.Minute, 3, false},
		"a few pages, the last just now":          {5 * time.Hour, 3 * time.Hour, time.Minute, 3, false},
		"a few pages, and nothing for an hour":    {5 * time.Hour, 3 * time.Hour, 61 * time.Minute, 3, true},
		"a possible false positive, however long": {99 * time.Hour, 99 * time.Hour, 98 * time.Hour, FPMinClean, false},
	} {
		f := &flagged{at: now.Add(-c.first)}
		f.last.Store(now.Add(-c.last).UnixNano())
		f.lastSeen.Store(now.Add(-c.seen).UnixNano())
		f.clean.Store(c.clean)
		if got := f.idle(now); got != c.want {
			t.Errorf("%s: forgotten %t, want %t", name, got, c.want)
		}
	}
}

// Looking through all of them takes a while, and an attack from new addresses asks
// for room with every request.
func TestReportMakesRoomOnceAMinute(t *testing.T) {
	now := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	r := NewReporter(now)
	forgets := func(at time.Time) bool {
		r.Record(Observation{Time: now.Add(-time.Hour), IP: netip.MustParseAddr("192.0.2.1"), Outcome: "shadow", Action: "tarpit"})
		r.makeRoom(at)
		return r.nflagged.Load() == 0
	}
	for i, step := range []struct {
		after time.Duration
		want  bool
	}{{0, true}, {30 * time.Second, false}, {61 * time.Second, true}, {90 * time.Second, false}} {
		if got := forgets(now.Add(step.after)); got != step.want {
			t.Errorf("step %d, after %s: made room %t, want %t", i, step.after, got, step.want)
		}
	}
	r.Reset(now)
	if !forgets(now.Add(91 * time.Second)) {
		t.Error("a new report waits for what the old one did")
	}
}
