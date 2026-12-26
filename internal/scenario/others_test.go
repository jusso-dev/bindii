package scenario

import (
	"fmt"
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
threshold: 3
decision: {action: tarpit, duration: 30m, scope: correlation, others: challenge}
reentry_guard: 5m
`

// A match names the addresses that took part, and an address that joins in
// while the scenario is guarded against repeating itself is not overlooked.
func TestMatchNamesWhoTookPart(t *testing.T) {
	e := engineWith(t, mustParse(t, othersYAML))
	send := func(at time.Duration, status int, ips ...string) (got []string) {
		for _, ip := range ips {
			x := ev(ip, at, "/", status)
			x.Client.CorrelationKey = "same"
			for _, m := range e.Process(x, 0) {
				if m.Others != "challenge" || m.Action != "tarpit" || m.Key.Val != "same" {
					t.Errorf("match %+v", m)
				}
				for _, a := range m.From {
					got = append(got, a.String())
				}
			}
		}
		slices.Sort(got)
		return got
	}
	check := func(what string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v took part, want %v", what, got, want)
		}
	}
	send(0, 200, "192.0.2.9") // a visitor
	check("two addresses", send(time.Second, 400, "192.0.2.1", "192.0.2.2", "192.0.2.1"), "192.0.2.1", "192.0.2.2")
	check("the same again, guarded", send(10*time.Second, 400, "192.0.2.1", "192.0.2.2", "192.0.2.1"))
	check("a third joins in", send(20*time.Second, 400, "192.0.2.3", "192.0.2.3", "192.0.2.3"), "192.0.2.1", "192.0.2.2", "192.0.2.3")
	check("later, one alone", send(10*time.Minute, 400, "192.0.2.4", "192.0.2.4", "192.0.2.4"), "192.0.2.4")

	var many []string
	for i := range 200 {
		many = append(many, fmt.Sprintf("198.51.100.%d", i))
	}
	e = engineWith(t, mustParse(t, strings.Replace(othersYAML, "threshold: 3", "threshold: 200", 1)))
	if got := send(0, 400, many...); len(got) != maxSources {
		t.Errorf("%d addresses remembered, want %d", len(got), maxSources)
	}
}

func TestOthersIsValidated(t *testing.T) {
	for change, want := range map[string]string{
		"others: challenge -> others: none":                 "",
		"others: challenge -> others: tarpit":               "",
		"others: challenge -> others: block":                "stronger",
		"others: challenge -> others: log":                  "one of",
		"scope: correlation -> scope: ip":                   "scope correlation",
		", others: challenge -> ":                           "",
		"action: tarpit -> action: challenge":               "",
		"action: tarpit, duration -> action: log, duration": "stronger",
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
