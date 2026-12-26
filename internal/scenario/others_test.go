package scenario

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const othersYAML = `
name: t/others
type: counter
version: 1
filter: "evt.Status == 400"
groupby: evt.Client.CorrelationKey
window: 1m
threshold: 4
decision: {action: tarpit, duration: 30m, scope: correlation, others: challenge}
reentry_guard: 5m
`

// A match names the addresses that had more than next to no part in it, and
// all that had any. One that joins in while the scenario is guarded against
// repeating itself is not overlooked.
func TestMatchNamesWhoTookPart(t *testing.T) {
	e := engineWith(t, mustParse(t, othersYAML))
	str := func(as []netip.Addr) (out []string) {
		for _, a := range as {
			out = append(out, a.String()[len("192.0.2."):])
		}
		slices.Sort(out)
		return out
	}
	// send makes requests from the addresses that end in the given numbers,
	// a second apart, and returns "from/took" for each match.
	now := time.Duration(0)
	send := func(status int, ends string) string {
		var got []string
		for _, end := range strings.Fields(ends) {
			now += time.Second
			x := ev("192.0.2."+end, now, "/", status)
			x.Client.CorrelationKey = "same"
			for _, m := range e.Process(x, 0) {
				if m.Others != "challenge" || m.Action != "tarpit" || m.Key.Val != "same" {
					t.Errorf("match %+v", m)
				}
				got = append(got, strings.Join(str(m.From), ",")+"/"+strings.Join(str(m.Took), ","))
			}
		}
		return strings.Join(got, " ")
	}
	for _, c := range []struct {
		what   string
		status int
		ends   string
		want   string
	}{
		{"a visitor", 200, "9 9 9", ""},
		{"one address, and another once", 400, "1 2 1 1", "1/1,2"},
		{"the same again, guarded", 400, "1 1 1 1", ""},
		{"a third joins in", 400, "3 3 3 3", "1,3/1,2,3"},
	} {
		if got := send(c.status, c.ends); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
	now += 10 * time.Minute
	if got, want := send(400, "4 5 6 7"), "/4,5,6,7"; got != want {
		t.Errorf("four addresses, once each: %q, want %q", got, want)
	}

	var many []string
	for i := range 200 {
		many = append(many, fmt.Sprint(i))
	}
	e = engineWith(t, mustParse(t, strings.Replace(othersYAML, "threshold: 4", "threshold: 200", 1)))
	if got := send(400, strings.Join(many, " ")); strings.Count(got, ",") != 0 && strings.Count(got, ",")+1 > maxSources {
		t.Errorf("%d addresses remembered, want at most %d", strings.Count(got, ",")+1, maxSources)
	}
}

// An IPv6 host has a /64, and may send each request from another address of it.
// A decision holds all of them, so the parts of all count together.
func TestIPv6HostTakesPartAsOne(t *testing.T) {
	e := engineWith(t, mustParse(t, othersYAML))
	var got []string
	for i, ip := range []string{"2001:470:7:7::1", "2001:470:7:7::2", "2001:470:8:8::1", "2001:470:7:7:a::3"} {
		x := ev(ip, time.Duration(i)*time.Second, "/", 400)
		x.Client.CorrelationKey = "same"
		for _, m := range e.Process(x, 0) {
			got = append(got, fmt.Sprint(m.From, m.Took))
		}
	}
	if want := []string{"[2001:470:7:7:a::3] [2001:470:8:8::1 2001:470:7:7:a::3]"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// Addresses that take turns pass the threshold when some of them have had a
// large enough part, and others not yet. Those that go on are held as well,
// although too few may be left to pass it again. A visitor with the same
// browser who comes later is not.
func TestThoseWhoGoOnAreHeld(t *testing.T) {
	e := engineWith(t, mustParse(t, `
name: t/rotation
type: counter
version: 1
filter: "evt.Status == 400"
groupby: evt.Client.CorrelationKey
distinct: evt.Path
spread: evt.Client.IP
min_spread: 5
window: 1m
threshold: 14
decision: {action: tarpit, duration: 30m, scope: correlation, others: challenge}
reentry_guard: 5m
`))
	held := map[string]bool{}
	answered := 0
	at := time.Duration(0)
	send := func(ip, path string) {
		at += time.Second
		if held[ip] {
			return
		}
		answered++
		x := ev(ip, at, path, 400)
		x.Client.CorrelationKey = "same"
		for _, m := range e.Process(x, 0) {
			for _, a := range m.From {
				held[a.String()] = true
			}
		}
	}
	for i := range 60 {
		send(fmt.Sprintf("192.0.2.%d", i%6), fmt.Sprintf("/word-%c%c", 'a'+i/26, 'a'+i%26))
	}
	if len(held) != 6 || answered != 6*minPart {
		t.Errorf("%d of 6 addresses are held after %d requests", len(held), answered)
	}
	at += 2 * time.Minute
	for i := range 6 {
		send("198.51.100.1", fmt.Sprintf("/old-%c", 'a'+i))
	}
	if held["198.51.100.1"] {
		t.Error("a visitor is held for what others did before")
	}
}

// Requests that come together weigh less, and add up all the same: whoever
// sends all it has at once is held for it, not only noticed.
func TestBatchesAreAPart(t *testing.T) {
	e := engineWith(t, mustParse(t, strings.Replace(othersYAML, "window: 1m", "distinct: evt.Path\nburst: 1s\nwindow: 1m", 1)))
	got := ""
	for i := range 40 {
		x := ev("192.0.2.1", time.Duration(i)*time.Millisecond, fmt.Sprintf("/word-%c%c", 'a'+i/26, 'a'+i%26), 400)
		x.Client.CorrelationKey, x.Took = "same", 500*time.Millisecond
		for _, m := range e.Process(x, 0) {
			got += fmt.Sprint(i, m.From)
		}
	}
	if got != "30 [192.0.2.1]" {
		t.Errorf("matches: %s", got)
	}
}

// What a client repeats adds nothing, so it is no part either.
func TestRepeatsAreNoPart(t *testing.T) {
	y := strings.Replace(othersYAML, "window: 1m", "distinct: evt.Path\nwindow: 1m", 1)
	for name, src := range map[string]string{
		"counter": y,
		"leaky":   strings.NewReplacer("type: counter", "type: leaky", "window: 1m\nthreshold: 4", "capacity: 3\nleak: 1m").Replace(y),
	} {
		e := engineWith(t, mustParse(t, src))
		var got []string
		for i := range 40 {
			ip, path := fmt.Sprintf("192.0.2.%d", 1+i%8), "/icon" // everyone misses the icon
			if i%8 == 7 {
				path = fmt.Sprintf("/word-%c", 'a'+i/8) // but one looks for more
			}
			x := ev(ip, time.Duration(i)*time.Second, path, 400)
			x.Client.CorrelationKey = "same"
			for _, m := range e.Process(x, 0) {
				got = append(got, fmt.Sprint(m.From, m.Took))
			}
		}
		if len(got) == 0 || got[0] != "[192.0.2.8] [192.0.2.1 192.0.2.8]" {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Every step of a sequence counts for the address it came from.
func TestSequenceNamesEveryAddress(t *testing.T) {
	e := engineWith(t, mustParse(t, `
name: t/chain
type: sequence
version: 1
groupby: evt.Client.CorrelationKey
window: 10m
steps:
  - {name: recon, filter: "evt.Status == 404", count: 4}
  - {name: exploit, filter: "evt.Status == 500"}
decision: {action: tarpit, duration: 1h, scope: correlation, others: none}
`))
	got := ""
	for i, c := range []struct {
		end    int
		status int
	}{{1, 404}, {2, 404}, {1, 404}, {3, 200}, {1, 404}, {4, 500}} {
		x := ev(fmt.Sprintf("192.0.2.%d", c.end), time.Duration(i)*time.Second, "/", c.status)
		x.Client.CorrelationKey = "agent"
		for _, m := range e.Process(x, 0) {
			got += fmt.Sprint(m.From, m.Took)
		}
	}
	if want := "[192.0.2.1] [192.0.2.2 192.0.2.1 192.0.2.4]"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func TestOthersIsValidated(t *testing.T) {
	for change, want := range map[string]string{
		"others: challenge -> others: none":                             "",
		"others: challenge -> others: tarpit":                           "",
		"others: challenge -> others: block":                            "stronger",
		"others: challenge -> others: log":                              "one of",
		"scope: correlation -> scope: ip":                               "scope correlation",
		", others: challenge -> ":                                       "",
		"groupby: evt.Client.CorrelationKey -> groupby: evt.Client.ASN": "groupby",
		"action: tarpit -> action: challenge":                           "",
		"action: tarpit, duration -> action: log, duration":             "stronger",
	} {
		from, to, _ := strings.Cut(change, " -> ")
		_, errs := ParseFile("t.yaml", []byte(strings.Replace(othersYAML, from, to, 1)))
		if (want == "") != (len(errs) == 0) || want != "" && !strings.Contains(errs.Error(), want) {
			t.Errorf("%q: %v, want %q", change, errs, want)
		}
	}
	// An override may weaken the action or change the scope.
	s := mustParse(t, othersYAML)
	for _, c := range []struct{ action, scope, want string }{{"tarpit", "correlation", "challenge"}, {"log", "correlation", "log"}, {"block", "ip", ""}} {
		o := s.clone()
		o.action, o.scope = c.action, scopes[c.scope]
		if got := o.Others(); got != c.want {
			t.Errorf("%s on %s: others get %q, want %q", c.action, c.scope, got, c.want)
		}
	}
}

// A visitor with the browser of an attacker loads a page whose session has
// expired: many requests at once, all refused. That is one thing that the
// visitor did, however many parts the page has.
func TestOnePageLoadIsNoPart(t *testing.T) {
	e := engineWith(t, mustParse(t, `
name: t/burst
type: counter
version: 1
filter: "evt.Status == 403"
groupby: evt.Client.CorrelationKey
distinct: evt.Path
burst: 1s
window: 1m
threshold: 15
decision: {action: tarpit, duration: 30m, scope: correlation, others: challenge}
reentry_guard: 5m
`))
	send := func(end string, at, took time.Duration, path string) (from []string) {
		x := ev("192.0.2."+end, at, path, 403)
		x.Client.CorrelationKey, x.Took = "same", took
		for _, m := range e.Process(x, 0) {
			for _, a := range m.From {
				from = append(from, a.String())
			}
		}
		return from
	}
	name := func(c string, i int) string { return "/" + c + "/" + string(rune('a'+i%26)) + string(rune('a'+i/26)) }
	held := map[string]bool{}
	for i := range 60 {
		for _, a := range send("9", time.Duration(i)*time.Millisecond, 500*time.Millisecond, name("page", i)) {
			held[a] = true
		}
	}
	for i := range 20 { // one after the other
		for _, a := range send("1", 2*time.Second+time.Duration(i)*time.Second, 50*time.Millisecond, name("guess", i)) {
			held[a] = true
		}
	}
	if !held["192.0.2.1"] || held["192.0.2.9"] {
		t.Errorf("held as attackers: %v", held)
	}
	// Whoever does it again and again has a part.
	for i := range 200 {
		for _, a := range send("5", 10*time.Second+time.Duration(i/20)*2*time.Second+time.Duration(i%20)*time.Millisecond, 500*time.Millisecond, name("batch", i)) {
			held[a] = true
		}
	}
	if !held["192.0.2.5"] {
		t.Error("ten batches of twenty are no part")
	}
}
