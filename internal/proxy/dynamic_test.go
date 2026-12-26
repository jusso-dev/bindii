package proxy

import (
	"math/rand/v2"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"
)

// dynamicIn must find what a look at every remembered client finds, however
// they came and went.
func TestRememberedClientsInsideANetwork(t *testing.T) {
	for seed := range uint64(100) {
		r := rand.New(rand.NewPCG(seed, 29)) // #nosec G404 -- repeatable test input
		now := time.Unix(1_800_000_000, 0)
		g := &RolloutGate{now: func() time.Time { return now }, dyn: map[netip.Addr]time.Time{}}
		addr := func() netip.Addr {
			if r.IntN(3) == 0 {
				return netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, byte(r.IntN(2)), 15: byte(r.IntN(8))})
			}
			return netip.AddrFrom4([4]byte{198, 51, byte(r.IntN(4)), byte(r.IntN(16))})
		}
		for range 120 {
			switch x := r.IntN(20); {
			case x < 12:
				g.noteDynamic(addr())
			case x < 17:
				now = now.Add(time.Duration(r.Int64N(int64(8 * time.Hour))))
			case x < 19:
				g.sweepDynamic()
			default:
				g.forgetDynamic()
			}
			a := addr()
			p, _ := a.Prefix(a.BitLen() - r.IntN(20))
			var want []netip.Addr
			for a, exp := range g.dyn {
				if p.Contains(a) && now.Before(exp) {
					want = append(want, a)
				}
			}
			slices.SortFunc(want, netip.Addr.Compare)
			if got := g.dynamicIn(p); !slices.Equal(got, want) {
				t.Fatalf("seed %d: inside %s: %v, want %v", seed, p, got, want)
			}
		}
	}
}

// A client that is remembered while a network around it is blocked is looked
// for at once. That must not order all remembered clients again.
func TestNewRememberedClientIsCheap(t *testing.T) {
	g := &RolloutGate{now: time.Now, dyn: map[netip.Addr]time.Time{}}
	for i := range maxRemembered - 50 { // so that some have to go, too
		g.dyn[netip.AddrFrom4([4]byte{100, byte(i >> 16), byte(i >> 8), byte(i)})] = time.Now().Add(rememberFor - time.Hour)
	}
	blocked := netip.MustParsePrefix("203.0.113.0/24")
	g.dynamicIn(blocked)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := range 100 {
		g.noteDynamic(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}))
		if n := len(g.dynamicIn(blocked)); n != i+1 {
			t.Fatalf("%d clients found, want %d", n, i+1)
		}
	}
	runtime.ReadMemStats(&after)
	if per := (after.TotalAlloc - before.TotalAlloc) / 100; per > 1<<20 {
		t.Errorf("each new client costs %d bytes", per)
	}
	if len(g.dynOrder) != len(g.dyn) || len(g.dyn) != maxRemembered || !slices.IsSortedFunc(g.dynOrder, netip.Addr.Compare) {
		t.Errorf("%d in order of %d", len(g.dynOrder), len(g.dyn))
	}
}

// Every network a feed blocks is compared with the remembered clients, of
// which there may be 100,000.
func BenchmarkRememberedInside(b *testing.B) {
	g := &RolloutGate{now: time.Now, dyn: map[netip.Addr]time.Time{}}
	for i := range maxRemembered {
		g.dyn[netip.AddrFrom4([4]byte{100, byte(i >> 16), byte(i >> 8), byte(i)})] = time.Now().Add(time.Hour)
	}
	p := netip.MustParsePrefix("203.0.112.0/20")
	for b.Loop() {
		g.dynamicIn(p)
	}
}
