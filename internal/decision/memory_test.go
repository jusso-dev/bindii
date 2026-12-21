package decision

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

func heapMB() float64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20)
}

// TestFeedScaleMemoryAndLookup loads a feed-sized set of indicators (1M in
// the nightly run via BINDII_MEMTEST_INDICATORS, 200k by default) as
// decisions, reports the memory per indicator and checks a lookup stays
// fast at that size.
func TestFeedScaleMemoryAndLookup(t *testing.T) {
	if testing.Short() {
		t.Skip("memory test")
	}
	n := 200000
	if v := os.Getenv("BINDII_MEMTEST_INDICATORS"); v != "" {
		_, _ = fmt.Sscan(v, &n)
	}
	before := heapMB()
	now := time.Now()
	s := NewStore(Options{MaxDecisions: n + 1000})
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < n; i++ {
		ip := netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)})
		if _, err := s.Add(ctx, dec(ScopeIP, ip.String(), "block", OriginFeed, 24*time.Hour, now)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 500; i++ {
		_, _ = s.Add(ctx, dec(ScopeCIDR, fmt.Sprintf("100.%d.%d.0/24", 64+i/256, i%256), "block", OriginFeed, 24*time.Hour, now))
	}
	load := time.Since(start)
	used := heapMB() - before
	if s.Len() != n+500 {
		t.Fatalf("stored %d of %d", s.Len(), n+500)
	}
	miss := identity.Client{IP: netip.MustParseAddr("203.0.113.7"), CorrelationKey: "k"}
	hit := identity.Client{IP: netip.MustParseAddr("11.0.1.2"), CorrelationKey: "k"}
	const rounds = 20000
	ls := time.Now()
	for i := 0; i < rounds; i++ {
		s.Lookup(miss, "")
		if _, ok := s.Lookup(hit, ""); !ok {
			t.Fatal("indicator not found")
		}
	}
	per := time.Since(ls) / (2 * rounds)
	t.Logf("%d indicators: heap +%.0f MB (%.0f bytes each), load %s, lookup %s", n, used, used*(1<<20)/float64(n), load.Round(time.Millisecond), per)
	// Budget: about 1 KB per decision including indexes and the change
	// ring, and lookups in microseconds whatever the size.
	if perDec := used * (1 << 20) / float64(n); perDec > 1536 {
		t.Fatalf("%.0f bytes per decision", perDec)
	}
	if per > 50*time.Microsecond {
		t.Fatalf("lookup %s at %d decisions", per, n)
	}
}
