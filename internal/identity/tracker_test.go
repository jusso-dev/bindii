package identity

import (
	"fmt"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

func net64(i int) netip.Addr {
	return netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff))
}

// Somebody has the networks of one IPv6 connection, and invents fingerprints. What
// that takes up is bounded, also if none of them comes again, and the browser that
// many visitors have is still known.
func TestTrackerTakesUpLittle(t *testing.T) {
	heap := func() int {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc) // #nosec G115 -- a size
	}
	before, now := heap(), time.Unix(1_800_000_000, 0)
	tr := newDistinctTracker(100000, 50)
	const window = 10 * time.Minute
	for i := range 2_000_000 { // within ten minutes
		at := now.Add(time.Duration(i) * window / 2_000_000)
		tr.observe(fmt.Sprint("invented", i%3000), net64(i/3000), at, window)
		if i%500 == 0 {
			tr.observe("popular", net64(1<<20+i/500), at, window)
		}
	}
	if took := (heap() - before) >> 20; took > 25 {
		t.Errorf("%d MB", took)
	}
	if n := tr.count("popular", now); n < 100 {
		t.Errorf("the popular browser has %d addresses", n)
	}
	tr.check(t)
	runtime.KeepAlive(tr)
}

// check compares what is counted with what is there.
func (t *distinctTracker) check(tb testing.TB) {
	tb.Helper()
	pairs := 0
	for _, s := range t.keys {
		pairs += len(s.seen)
	}
	if pairs != t.pairs || pairs > t.most {
		tb.Fatalf("%d addresses, counted %d, at most %d", pairs, t.pairs, t.most)
	}
}

// Each request has another fingerprint, so every key has one address. The one that is
// seen just then stays when room is made.
func TestTrackerOfManyKeys(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := newDistinctTracker(1_000_000, 50)
	tr.most = 400
	for i := range 20_000 {
		key := fmt.Sprint("invented", i)
		if n := tr.observe(key, net64(i%300), now.Add(time.Duration(i)*time.Millisecond), 10*time.Minute); n != 1 || tr.keys[key] == nil {
			t.Fatalf("key %d has %d addresses", i, n)
		}
		tr.check(t)
	}
	// Once they are over, they go before anybody else.
	at := now.Add(time.Hour)
	for i := range 390 {
		tr.observe(fmt.Sprint("later", i%10), net64(i/10), at, 10*time.Minute)
	}
	tr.check(t)
	for i := range 10 {
		if n := len(tr.keys[fmt.Sprint("later", i)].seen); n != 39 {
			t.Errorf("key %d has %d addresses", i, n)
		}
	}
	if len(tr.keys) != 10 {
		t.Errorf("%d keys", len(tr.keys))
	}
	tr.rotate()
	tr.check(t)
}

// Somebody invents so many fingerprints that not all can be kept. The browser that
// visitors have stays common, once it is.
func TestTrackerKeepsWhatVisitorsHave(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := newDistinctTracker(1000, 50)
	tr.most = 5000
	for i := range 100_000 {
		at := now.Add(time.Duration(i) * time.Millisecond)
		tr.observe(fmt.Sprint("invented", i%200), net64(i/200), at, 10*time.Minute)
		if i%20 != 0 {
			continue
		}
		if n := tr.observe("popular", net64(1<<20+i/20), at, 10*time.Minute); i > 20*60 && n <= 50 {
			t.Fatalf("after %d requests, the popular browser has %d addresses", i, n)
		}
		tr.check(t)
	}
}

// What is over gives back its space, also where a key stays in use.
func TestTrackerGivesBackSpace(t *testing.T) {
	now, window := time.Unix(1_800_000_000, 0), 10*time.Minute
	tr := newDistinctTracker(100000, 50)
	for i := range 1000 {
		tr.observe("many", net64(i), now, window)
	}
	tr.observe("many", net64(0), now.Add(time.Hour), window)
	if s := tr.keys["many"]; len(s.seen) != 1 || s.most != 1 {
		t.Errorf("%d addresses, with space for %d", len(s.seen), s.most)
	}
	tr.check(t)
}

// Somebody has 100 networks, and as many fingerprints as it takes to use up all there
// is room for, each used all the time. On a small site, visitors come less often.
func TestTrackerKeepsWhatFewVisitorsHave(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := newDistinctTracker(10000, 50)
	tr.most = 50_000
	for i := range 100 {
		tr.observe("popular", net64(1<<20+i), now, 10*time.Minute)
	}
	for i := range 200_000 {
		at := now.Add(time.Duration(i) * time.Millisecond)
		tr.observe(fmt.Sprint("invented", i%510), net64(i/510%100), at, 10*time.Minute)
	}
	if n := tr.count("popular", now); n < 90 { // some share a counter with an inventor
		t.Errorf("the popular browser has %d addresses", n)
	}
	tr.check(t)
}

// The key that is seen just then had an address already when it had to go.
func TestTrackerCountsWhatComesBack(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := newDistinctTracker(1_000_000, 50)
	tr.most = 401
	for i := range 5000 {
		tr.observe(fmt.Sprint("invented", i/2), net64(i), now.Add(time.Duration(i)*time.Millisecond), 10*time.Minute)
		tr.check(t)
	}
}

// Keys that go because there are too many of them take their addresses along.
func TestTrackerCountsWhatIsEvicted(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := newDistinctTracker(100, 50)
	for i := range 2000 {
		tr.observe(fmt.Sprint("invented", i/2), net64(i), now.Add(time.Duration(i)*time.Millisecond), 10*time.Minute)
		tr.check(t)
	}
}

// People behind one address have several browsers, up to some dozens in an office.
// They are not taken for somebody who invents them.
func TestTrackerKeepsOffices(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := newDistinctTracker(10000, 50)
	tr.most = 50_000
	for office := range 100 {
		for browser := range 40 {
			tr.observe(fmt.Sprint("browser", browser), net64(1<<20+office), now, 10*time.Minute)
		}
	}
	for i := range 200_000 {
		tr.observe(fmt.Sprint("invented", i%510), net64(i/510%100), now.Add(time.Duration(i)*time.Millisecond), 10*time.Minute)
	}
	for browser := range 40 {
		if n := tr.count(fmt.Sprint("browser", browser), now); n < 90 { // some share a counter with others
			t.Errorf("browser %d has %d of 100 addresses", browser, n)
		}
	}
}
