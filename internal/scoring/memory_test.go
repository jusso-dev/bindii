package scoring

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

func heapMB() float64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20)
}

// TestStoreMemoryUnderHighCardinality drives far more distinct clients and
// paths through the engine than the store may hold, and checks the heap
// stays within the configured budget plus a fixed overhead: eviction, not
// growth, absorbs high cardinality. BINDII_MEMTEST_CLIENTS scales it up for
// the nightly run.
func TestStoreMemoryUnderHighCardinality(t *testing.T) {
	modeltest.Simulation(t)
	if testing.Short() {
		t.Skip("memory test")
	}
	clients := 40000
	if v := os.Getenv("BINDII_MEMTEST_CLIENTS"); v != "" {
		_, _ = fmt.Sscan(v, &clients)
	}
	const budgetMB = 64
	before := heapMB()
	e := NewEngine(DefaultSettings(), Options{Store: StoreOptions{MaxEntries: 1 << 30, MaxMemory: budgetMB << 20}})
	defer func() { _ = e.Close(context.Background()) }()
	for i := 0; i < clients; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		c := identity.Client{IP: a, CorrelationKey: fmt.Sprintf("k%d", i), Prefix: identity.DefaultPrefix(a), UserAgent: "agent"}
		for j := 0; j < 3; j++ {
			ev := req(c, "GET", fmt.Sprintf("/p/%d/%d", i, j), fmt.Sprintf("q%d=1", j), "", 200)
			ev.SessionKey = fmt.Sprintf("s%d", i)
			ev.Time = t0.Add(time.Duration(i) * time.Millisecond)
			e.ObserveSync(ev)
		}
	}
	st := e.Stats().Store
	used := heapMB() - before
	t.Logf("%d clients x 3 paths: %d entries, %d evictions, heap +%.1f MB (budget %d MB)", clients, st.Entries, st.Evictions, used, budgetMB)
	if st.Evictions == 0 {
		t.Fatal("store never evicted: the cap is not in force")
	}
	// The window estimate is deliberately conservative; allow a 25%
	// margin plus 16 MB of engine overhead.
	if limit := budgetMB*1.25 + 16; used > limit {
		t.Fatalf("heap grew %.1f MB, above %.0f MB", used, limit)
	}
}
