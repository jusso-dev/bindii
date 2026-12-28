package scenario

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// What is counted is about what is there, whatever a scenario remembers.
func TestMemoryIsCountedForAllKinds(t *testing.T) {
	modeltest.Simulation(t)
	const head = "version: 1\ngroupby: evt.Client.IP\ndecision: {action: log}\nname: t/"
	steps := "steps:\n  - {name: a, filter: \"evt.Status == 401\", count: %d}\n  - {name: b, filter: \"evt.Status == 500\", count: 1}\n"
	for name, c := range map[string]struct {
		def    string
		events int
		key    int // how long the path is
	}{
		"ring":     {"ring\ntype: counter\nfilter: \"evt.Status == 401\"\nwindow: 1h\nthreshold: 1000\n", 2, 0},
		"distinct": {"distinct\ntype: counter\nfilter: \"evt.Status == 401\"\ndistinct: evt.Path\nwindow: 1h\nthreshold: 256\n", 200, 0},
		"spread":   {"spread\ntype: counter\nfilter: \"evt.Status == 401\"\ndistinct: evt.Path\nspread: evt.Path\nmin_spread: 200\nwindow: 1h\nthreshold: 256\n", 200, 0},
		"others":   {"others\ntype: leaky\nfilter: \"evt.Status == 401\"\ncapacity: 1000\nleak: 1h\n", 100, 0},
		"exact":    {"exact\ntype: sequence\nwindow: 1h\n" + fmt.Sprintf(steps, 250), 200, 0},
		"buckets":  {"buckets\ntype: sequence\nwindow: 1h\n" + fmt.Sprintf(steps, 1000), 2, 0},
		"keys":     {"keys\ntype: leaky\nfilter: \"evt.Status == 401\"\ncapacity: 1000\nleak: 1h\n", 1, 400},
	} {
		t.Run(name, func(t *testing.T) {
			def := head + c.def
			if name == "others" {
				def = strings.Replace(strings.Replace(def, "evt.Client.IP", "evt.Client.CorrelationKey", 1), "{action: log}", "{action: tarpit, scope: correlation, others: challenge}", 1)
			}
			if name == "keys" {
				def = strings.Replace(def, "evt.Client.IP", "evt.Path", 1)
			}
			s := mustParse(t, def)
			st := newScenState(s, 10000)
			const groups = 300
			run := func(from int) {
				for g := range groups {
					for n := range c.events {
						x := ev(fmt.Sprintf("10.%d.%d.%d", from, g>>8, g&255), time.Duration(n)*time.Second, fmt.Sprintf("/%s%d", kitchen[n%24], n), 401)
						x.Client.CorrelationKey = fmt.Sprint(from, "-", g)
						if name == "others" {
							x.Client.IP = ev(fmt.Sprintf("10.%d.%d.%d", n, g>>8, g&255), 0, "/", 401).Client.IP
						}
						if c.key > 0 {
							x.Path = fmt.Sprintf("/%d-%d-%s", from, g, strings.Repeat("k", c.key))
						}
						e := FromEvent(x, 0)
						_, _ = st.process(s, x, newInput(&e))
						st.measure()
					}
				}
			}
			heap := func() int {
				runtime.GC()
				runtime.GC()
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				return int(m.HeapAlloc) // #nosec G115 -- a size
			}
			run(1) // what is there only once
			before, counted := heap(), st.used
			run(2)
			run(3)
			run(4)
			is, says := heap()-before, st.used-counted
			t.Logf("%d bytes for each, counted %d", is/groups/3, says/groups/3)
			if is > says*5/4 || says > is*7/4 {
				t.Errorf("%d bytes are there, and %d counted", is, says)
			}
			runtime.KeepAlive(st)
		})
	}
}

// The latest stay, and what takes up little stays, too.
func TestMemoryIsTakenFromTheLargest(t *testing.T) {
	modeltest.Simulation(t)
	small := mustParse(t, "name: t/small\nversion: 1\ntype: leaky\nfilter: \"evt.Status == 403\"\ncapacity: 1000\nleak: 1h\ndecision: {action: log}\n")
	large := mustParse(t, "name: t/large\nversion: 1\ntype: counter\nfilter: \"evt.Status == 401\"\ndistinct: evt.Path\nwindow: 1h\nthreshold: 256\ndecision: {action: log}\n")
	e := NewEngine(EngineOptions{Budget: time.Second, MaxMemory: 2 << 20})
	e.SetScenarios([]*Scenario{small, large})
	at := time.Duration(0)
	one := func(client, n, status int) *scoring.Event {
		at += time.Millisecond
		x := ev(fmt.Sprintf("10.0.%d.%d", client>>8, client&255), at, fmt.Sprintf("/%s%d", kitchen[n%24], n), status)
		e.Process(x, 0)
		return x
	}
	for client := range 100 {
		one(client, 0, 403)
	}
	var last *scoring.Event
	for client := range 400 {
		for n := range 100 {
			last = one(1000+client, n, 401)
		}
	}
	if n := e.states["t/small"].lru.Len(); n != 100 {
		t.Errorf("%d of 100 are left where little is taken up", n)
	}
	st := e.states["t/large"]
	if n := st.lru.Len(); n < 20 || n > 390 {
		t.Errorf("%d are left where most is taken up", n)
	}
	if _, ok := st.m[last.HostName()]; !ok {
		t.Error("the latest is forgotten")
	}
	if _, ok := st.m["10.0.3.232"]; ok { // the first of them
		t.Error("the first is still there")
	}
	if _, ok := e.sigs.m["evt.Client.IP\x00"+last.HostName()]; !ok {
		t.Error("the history of the latest is forgotten")
	}
}
