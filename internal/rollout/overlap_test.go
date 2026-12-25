package rollout

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
)

func randomPrefix(r *rand.Rand) netip.Prefix {
	if r.IntN(2) == 0 {
		// Few distinct bytes, so that networks often contain each other.
		a := netip.AddrFrom4([4]byte{10, byte(r.IntN(2)), byte(r.IntN(3) * 64), byte(r.IntN(256))})
		p, _ := a.Prefix(8 + r.IntN(25))
		return p
	}
	a := [16]byte{0x20, 1, 0x0d, 0xb8, byte(r.IntN(2)), byte(r.IntN(3) * 64), 15: byte(r.IntN(4))}
	p, _ := netip.AddrFrom16(a).Prefix(20 + r.IntN(109))
	return p
}

// Overlapping must find what a look at every network finds.
func TestOverlappingAgainstScan(t *testing.T) {
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 23)) // #nosec G404 -- repeatable test input
		var spec AllowlistSpec
		for range r.IntN(40) {
			spec.CIDRs = append(spec.CIDRs, randomPrefix(r).String())
		}
		a, err := NewAllowlist(spec)
		if err != nil {
			t.Fatal(err)
		}
		for range 50 {
			p := randomPrefix(r)
			var want []netip.Prefix
			for _, c := range spec.CIDRs {
				if q := netip.MustParsePrefix(c); q.Overlaps(p) && !slices.Contains(want, q) {
					want = append(want, q)
				}
			}
			got := a.Overlapping(p)
			slices.SortFunc(got, netip.Prefix.Compare)
			slices.SortFunc(want, netip.Prefix.Compare)
			if !slices.Equal(got, want) {
				t.Fatalf("seed %d: networks overlapping %s: %v, want %v", seed, p, got, want)
			}
		}
	}
}

// Every network a feed blocks is compared with the allowlist, which may hold a
// million of them.
func BenchmarkOverlapping(b *testing.B) {
	var spec AllowlistSpec
	for i := range 200_000 {
		spec.CIDRs = append(spec.CIDRs, fmt.Sprintf("%d.%d.%d.0/24", 11+i>>16, i>>8&255, i&255))
	}
	a, err := NewAllowlist(spec)
	if err != nil {
		b.Fatal(err)
	}
	p := netip.MustParsePrefix("203.0.112.0/20")
	for b.Loop() {
		a.Overlapping(p)
	}
}
