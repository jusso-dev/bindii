package scenario

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
	"github.com/jusso-dev/bindii/scenarios"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// guessing is a request of one of many addresses that stay below the thresholds:
// each is another password, key and page.
func guessing(client, n int, at time.Duration) *scoring.Event {
	ip := fmt.Sprintf("2001:db8:%x:%x::1", client>>16, client&0xffff)
	x := ev(ip, at, fmt.Sprintf("/%s-%d", kitchen[n%24], client*100+n), 401)
	x.Client.CorrelationKey = fmt.Sprint("browser", client)
	if n%2 == 0 {
		body := fmt.Appendf(nil, `{"username":"user%d","password":"guess-%d-%d"}`, n, client, n)
		x.Method, x.ContentType, x.Path, x.RawPath = "POST", "application/json", "/login", "/login"
		x.SetText("/login", "", body)
		x.SetStatus(401)
		x.SearchGuess("", body, false)
	}
	return x
}

// Whoever has thousands of addresses cannot make Bindii take up more than it may.
// Somebody who comes back all the time is not forgotten for it, and is still held.
func TestMemoryIsBounded(t *testing.T) {
	modeltest.Simulation(t)
	const most = 8 << 20
	rep := NewLoader(LoaderOptions{Sources: []Source{{Origin: "bundled", FS: scenarios.Bundled}}}).Load()
	heap := func() int {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc) // #nosec G115 -- a size
	}
	before := heap()
	e := NewEngine(EngineOptions{Budget: time.Second, MaxMemory: most})
	e.SetScenarios(rep.Loaded)
	at, held := time.Duration(0), 0
	for n := range 14 {
		for client := range 2000 {
			e.Process(guessing(client, n, at), 0)
			at += 10 * time.Millisecond
			if client%200 == 0 { // every two seconds
				x := guessing(1<<20, n*10+client/200, at)
				x.Client.CorrelationKey = "one who goes on"
				held += len(acted(run(e, x)))
			}
		}
	}
	if took := heap() - before; took > most+4<<20 { // what is remembered of sign-ins has a bound of its own
		t.Errorf("%d MB, and %d MB are allowed", took>>20, most>>20)
	}
	if held == 0 {
		t.Error("somebody who goes on is not held")
	}
	if e.Stats().Evicted == 0 {
		t.Error("nobody has been forgotten")
	}
	// What is counted is what is there.
	entries := 0
	for el := e.sigs.lru.Front(); el != nil; el = el.Next() {
		entries += el.Value.(*sigEntry).takes()
	}
	if entries != e.sigs.used {
		t.Errorf("entries: %d, counted %d", entries, e.sigs.used)
	}
	total := entries
	for name, st := range e.states {
		groups := 0
		for el := st.lru.Front(); el != nil; el = el.Next() {
			groups += el.Value.(*group).takes()
		}
		if groups != st.used || len(st.m) != st.lru.Len() {
			t.Errorf("%s: %d, counted %d; %d of %d", name, groups, st.used, len(st.m), st.lru.Len())
		}
		total += groups
	}
	if total > most || total < most/2 {
		t.Errorf("%d bytes counted", total)
	}
	e.Sweep(t0.Add(at+24*time.Hour), time.Hour)
	for name, st := range e.states {
		if st.used != 0 {
			t.Errorf("%s: %d after all are gone", name, st.used)
		}
	}
	runtime.KeepAlive(e)
}

// Without a bound, all are remembered.
func TestMemoryWithoutBound(t *testing.T) {
	e := bundled(t)
	for client := range 3000 {
		e.Process(guessing(client, client%2, time.Duration(client)*time.Millisecond), 0)
	}
	if n := e.sigs.lru.Len(); n < 6000 || e.Stats().Evicted != 0 {
		t.Errorf("%d entries, %d forgotten", n, e.Stats().Evicted)
	}
}

// What is remembered of clients for evt.OftenRejected and the like is bounded as
// well, if no scenario counts anything.
func TestMemoryOfClientsIsBounded(t *testing.T) {
	const most = 1 << 20
	e := NewEngine(EngineOptions{Budget: time.Second, MaxMemory: most})
	e.SetScenarios([]*Scenario{mustParse(t, "name: t/never\ntype: trigger\nversion: 1\nfilter: \"evt.Path == '/never'\"\ndecision: {action: log}\n")})
	for client := range 3000 {
		e.Process(guessing(client, client%2, time.Duration(client)*time.Millisecond), 0)
	}
	if e.sigs.used > most || e.sigs.used < most*9/10 {
		t.Errorf("%d bytes", e.sigs.used)
	}
}

// What is over does not take up space any longer than until the client comes again.
func TestMemoryIsGivenBack(t *testing.T) {
	s := mustParse(t, "name: t/many\nversion: 1\ntype: counter\nfilter: \"evt.Status == 401\"\ndistinct: evt.Path\nwindow: 1m\nthreshold: 256\ndecision: {action: log}\n")
	e := engineWith(t, s)
	send := func(n int, at time.Duration) int {
		e.Process(ev("192.0.2.1", at, fmt.Sprintf("/%s%d", kitchen[n%24], n), 401), 0)
		return e.states["t/many"].used
	}
	most := 0
	for n := range 200 {
		most = send(n, time.Duration(n)*time.Millisecond)
	}
	if left := send(1000, time.Hour); left > most/5 {
		t.Errorf("%d of %d bytes are left", left, most)
	}
}

// Of the clients that are remembered for evt.OftenRejected and the like, the latest
// stay.
func TestMemoryKeepsTheLatestClients(t *testing.T) {
	e := NewEngine(EngineOptions{Budget: time.Second, MaxMemory: 1 << 20})
	e.SetScenarios([]*Scenario{mustParse(t, "name: t/never\ntype: trigger\nversion: 1\nfilter: \"evt.Path == '/never'\"\ndecision: {action: log}\n")})
	for client := range 3000 {
		x := guessing(client, 1, time.Duration(client)*time.Millisecond)
		e.Process(x, 0)
		if e.sigs.m["evt.Client.CorrelationKey\x00"+x.Client.CorrelationKey] == nil {
			t.Fatalf("client %d is forgotten at once", client)
		}
	}
	if e.sigs.m["evt.Client.CorrelationKey\x00browser0"] != nil || e.sigs.m["evt.Client.CorrelationKey\x00browser2900"] == nil {
		t.Error("the first is still there, or one of the latest is not")
	}
}
