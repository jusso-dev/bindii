package scenario

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

const spreadYAML = `
name: t/spread
type: counter
version: 1
filter: "evt.Status >= 400"
groupby: evt.Client.CorrelationKey
distinct: evt.PayloadSig
spread: evt.Client.IP
window: 10m
threshold: 12
min_spread: 8
decision: {action: log, scope: correlation}
`

// Clients that share a fingerprint and run into the same few errors are not
// one client that rotates its address, however many they are. One that does
// has a new payload from each address.
func TestSpreadCountsWhereNewValuesComeFrom(t *testing.T) {
	type req struct{ ip, path string }
	run := func(rs []req, gap time.Duration) int {
		e := engineWith(t, mustParse(t, spreadYAML))
		n := 0
		for i, r := range rs {
			x := ev(r.ip, time.Duration(i)*gap, r.path, 404)
			x.PayloadSig = scoring.PayloadSignature(r.path, "", nil)
			x.Client.CorrelationKey = "same-phone"
			n += len(e.Process(x, 0))
		}
		return n
	}
	ip := func(i int) string { return fmt.Sprintf("203.0.113.%d", i) }
	var icons, scan, slow, one, few []req
	for i := range 200 {
		icons = append(icons, req{ip(i), fmt.Sprintf("/icon-%c", 'a'+i%11)}) // 11 errors that everyone meets
		scan = append(scan, req{ip(i % 8), fmt.Sprintf("/word-%d", i)})
		slow = append(slow, req{ip(i / 20), fmt.Sprintf("/word-%d", i)}) // changes its address every 20 requests
		one = append(one, req{ip(1), fmt.Sprintf("/word-%d", i)})
		few = append(few, req{ip(i % 7), fmt.Sprintf("/word-%d", i)})
	}
	for _, c := range []struct {
		name string
		rs   []req
		gap  time.Duration
		want bool
	}{
		{"visitors with the same errors", icons, time.Second, false},
		{"scan from 8 addresses", scan, time.Second, true},
		{"scan that changes its address now and then", slow, time.Second, true},
		{"scan from one address", one, time.Second, false},
		{"scan from 7 addresses", few, time.Second, false},
		{"scan slower than the window", scan, 2 * time.Minute, false},
	} {
		if n := run(c.rs, c.gap); (n > 0) != c.want {
			t.Errorf("%s: %d matches, want any: %t", c.name, n, c.want)
		}
	}
}

func TestSpreadIsValidated(t *testing.T) {
	for change, want := range map[string]string{
		"min_spread: 8 -> min_spread: 0":                      "min_spread",
		"min_spread: 8 -> min_spread: 13":                     "min_spread",
		"min_spread: 8 -> ":                                   "min_spread",
		"spread: evt.Client.IP\n -> \n":                       "min_spread",
		"spread: evt.Client.IP -> spread: evt.Nothing":        "spread",
		"distinct: evt.PayloadSig\n -> \n":                    "spread",
		"type: counter -> type: leaky\ncapacity: 5\nleak: 1s": "spread",
	} {
		from, to, _ := strings.Cut(change, " -> ")
		y := strings.Replace(spreadYAML, from, to, 1)
		if y == spreadYAML {
			t.Fatalf("%q changes nothing", change)
		}
		_, errs := ParseFile("t.yaml", []byte(y))
		if len(errs) == 0 || !strings.Contains(errs.Error(), want) {
			t.Errorf("%q: %v, want an error about %s", change, errs, want)
		}
	}
	a, b := mustParse(t, spreadYAML), mustParse(t, strings.Replace(spreadYAML, "min_spread: 8", "min_spread: 9", 1))
	if a.hash() == b.hash() {
		t.Error("a reload that changes min_spread keeps the old state")
	}
}
