package scenario

import (
	"net/netip"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// In an outage nobody has a part in what a scenario counts for the errors of the
// application, whether they came one by one or all at once. Otherwise they count
// like any others.
func TestPartInAnOutage(t *testing.T) {
	s := mustParse(t, `
name: t/part
version: 1
type: counter
filter: "evt.Status >= 400"
groupby: evt.Client.CorrelationKey
distinct: evt.PayloadSig
window: 1m
threshold: 100
decision: { action: tarpit, duration: 1m, scope: correlation, others: challenge }
`)
	const alone, together = weightFull, weightBurst
	type counted struct{ n, status, weight int }
	for name, c := range map[string]struct {
		events          []counted
		quiet, inOutage bool // has a part
	}{
		"two errors":                       {[]counted{{2, 500, alone}}, false, false},
		"three":                            {[]counted{{3, 500, alone}}, true, false},
		"three that are about the request": {[]counted{{3, 400, alone}}, true, true},
		"some of both":                     {[]counted{{2, 400, alone}, {5, 500, alone}}, true, false},
		"sixty at once":                    {[]counted{{60, 500, together}}, false, false},
		"sixty at once, and three about requests": {[]counted{{60, 500, together}, {3, 400, alone}}, true, true},
		"one by one, and sixty at once":           {[]counted{{2, 500, alone}, {60, 500, together}, {2, 400, alone}}, true, false},
	} {
		g, addr, now := &group{}, netip.MustParseAddr("203.0.113.9"), t0
		for _, x := range c.events {
			for range x.n {
				now = now.Add(time.Millisecond)
				g.took(s, &Evt{Status: x.status, ServedBefore: true}, addr, now, x.weight)
			}
		}
		if len(g.from) != 1 || g.from[0].part(s, false) != c.quiet || g.from[0].part(s, true) != c.inOutage {
			t.Errorf("%s: %+v has a part %t, in an outage %t", name, g.from, g.from[0].part(s, false), g.from[0].part(s, true))
		}
		if g.blameless(s, now) {
			t.Errorf("%s: nobody is to blame, and there is no outage", name)
		}
		g.took(s, &Evt{Status: 500, ServedBefore: true, Outage: true}, addr, now, together)
		only := c.events[0].status == 500 && len(c.events) == 1
		if !g.inOutage(s, now) || g.inOutage(s, now.Add(2*time.Minute)) || g.blameless(s, now) != only {
			t.Errorf("%s: after a sign of an outage: %t, blameless %t", name, g.inOutage(s, now), g.blameless(s, now))
		}
	}
}

// Only a server error is one of an outage, and only where the address has been
// served.
func TestOutageField(t *testing.T) {
	e := engineWith(t, mustParse(t, `
name: t/outage
version: 1
type: trigger
filter: "evt.Outage"
decision: { action: tarpit, duration: 1m, scope: ip }
`))
	send := func(ip, host string, status int, broken bool) bool {
		x := ev(ip, 0, "/", 0)
		x.Broken, x.Host = broken, host
		if broken {
			x.Worked = 2
		}
		x.SetText("/api/search", "q=kettle", nil)
		x.SetStatus(status)
		return len(run(e, x)) > 0
	}
	const visitor, stranger = "203.0.113.1", "203.0.113.2"
	for i, c := range []struct {
		ip, host string
		status   int
		broken   bool
		want     bool
	}{
		{visitor, "shop.example", 200, false, false},
		{visitor, "shop.example", 500, false, false}, // its own fault, for all that is known
		{visitor, "other.example", 500, true, true},
		{visitor, "shop.example", 500, false, false}, // that was another site
		{visitor, "shop.example", 500, true, true},
		{visitor, "shop.example", 500, false, true},
		{visitor, "shop.example", 502, false, true},
		{visitor, "shop.example", 400, false, false},
		{visitor, "shop.example", 200, false, false},
		{stranger, "shop.example", 500, false, false},
	} {
		if got := send(c.ip, c.host, c.status, c.broken); got != c.want {
			t.Errorf("%d: %+v: %t", i, c, got)
		}
	}
	// Whoever asks for many hosts does not fill the memory.
	s := newSigStore(10)
	for i := range 2 * maxFailing {
		s.noteFailing(&scoring.Event{Worked: 2, Host: string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)), Time: t0})
	}
	if n := len(s.failing); n != maxFailing {
		t.Errorf("%d hosts remembered", n)
	}
}

// One request that worked once and then fails is no sign of an outage, because
// creating the same thing twice does that. Three different ones are, also if
// other endpoints fail meanwhile.
func TestDifferentRequestsTellOfAnOutage(t *testing.T) {
	s := newSigStore(10)
	event := func(path, query string, worked int) *scoring.Event {
		x := ev("203.0.113.1", 0, "/", 0)
		x.Worked = worked
		x.SetText(path, query, nil)
		x.SetStatus(500)
		return x
	}
	for i, c := range []struct {
		path, query string
		worked      int
		want        bool
	}{
		{"/a", "q=kettle", 1, false}, {"/a", "q=kettle", 1, false}, {"/a", "q=kettle", 1, false}, {"/a", "q=teapot", 1, false}, {"/b", "q=cup", 1, false},
		{"/a", "q=saucer", 0, false}, {"/a", "q=mug", 1, true}, {"/a", "q=beans", 0, true}, {"/b", "q=cup", 0, false}, {"/c", "q=cup", 2, true}, {"/d", "q=cup", 0, false},
		{"/e", "q=cup", 2, true}, {"/d", "q=cup", 0, true}, // three endpoints fail
	} {
		x := event(c.path, c.query, c.worked)
		if s.noteFailing(x); s.outage(x) != c.want {
			t.Errorf("%d: %+v: an outage %t", i, c, !c.want)
		}
	}
}

// What was an outage an hour ago is none now, and what failed then does not help
// to tell of another one.
func TestSignsOfAnOutageWearOff(t *testing.T) {
	s, now := newSigStore(10), time.Duration(0)
	send := func(query string, worked int) bool {
		x := ev("203.0.113.1", now, "/", 0)
		x.Worked = worked
		x.SetText("/a", query, nil)
		x.SetStatus(500)
		s.noteFailing(x)
		return s.outage(x)
	}
	if !send("q=kettle", 2) || !send("q=teapot", 1) || !send("q=saucer", 0) {
		t.Fatal("no outage")
	}
	for i, query := range []string{"q=cup", "q=mug", "q=jug", "q=lid"} {
		now += time.Hour
		if send(query, 1) {
			t.Errorf("%d: one a while ago, and one now", i)
		}
	}
	for i, query := range []string{"q=beans", "q=sugar"} {
		if now += time.Minute; send(query, 1) != (i == 1) {
			t.Errorf("%s: an outage %t", query, i != 1)
		}
	}
}
