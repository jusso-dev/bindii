package scenario

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

const perAddressYAML = `
name: test/per-address
type: counter
version: 1
filter: "evt.Status == 404"
distinct: evt.Path
window: 1m
threshold: 5
decision: {action: block, duration: 1h, scope: ip}
reentry_guard: 10m
`

// An IPv6 host has a /64, so that nobody has to send two requests from one
// address. What counts by address counts all of them as one. The decision is
// for the address if only one took part, because others may have the rest of the
// network, and for all of them as soon as the host changes it.
func TestIPv6HostIsOneClient(t *testing.T) {
	for name, c := range map[string]struct {
		address func(i int) string
		want    []string // after which request, and for whom
	}{
		"one address": {func(int) string { return "2001:470:7:7::1" }, []string{"5 2001:470:7:7::1"}},
		"another each time, held at once for all": {func(i int) string { return fmt.Sprintf("2001:470:7:7::%x", i+1) },
			[]string{"5 2001:470:7:7::/64"}},
		"another once the first is held": {func(i int) string { return fmt.Sprintf("2001:470:7:7::%x", 1+i/5) },
			[]string{"5 2001:470:7:7::1", "10 2001:470:7:7::/64"}},
		"another once the lowest is held": {func(i int) string { return []string{"2001:470:7:7::", fmt.Sprintf("2001:470:7:7::%x", i)}[min(i/5, 1)] },
			[]string{"5 2001:470:7:7::", "10 2001:470:7:7::/64"}},
		"other networks":                   {func(i int) string { return fmt.Sprintf("2001:470:7:%x::1", i+1) }, nil},
		"people in an internal network":    {func(i int) string { return fmt.Sprintf("fd00:7:7:7::%x", i+1) }, nil},
		"people in an IPv4 network":        {func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) }, nil},
		"an IPv4 address in an IPv6 shape": {func(int) string { return "::ffff:198.51.100.7" }, []string{"5 198.51.100.7"}},
	} {
		e := engineWith(t, mustParse(t, perAddressYAML))
		var got []string
		for i := range 20 {
			for _, m := range run(e, ev(c.address(i), time.Duration(i)*time.Second, fmt.Sprintf("/x%c", 'a'+i), 404)) {
				got = append(got, fmt.Sprint(i+1, " ", m.Key.Val))
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// What another address of the /64 did long ago is no reason to hold all.
func TestForgottenNeighbour(t *testing.T) {
	for since, want := range map[time.Duration]string{40 * time.Second: "2001:470:7:7::/64", 2 * time.Minute: "2001:470:7:7::1", 40 * time.Hour: "2001:470:7:7::1"} {
		e, got := engineWith(t, mustParse(t, perAddressYAML)), ""
		run(e, ev("2001:470:7:7::99", 0, "/typo", 404))
		for i := range 5 {
			for _, m := range run(e, ev("2001:470:7:7::1", since+time.Duration(i)*time.Second, fmt.Sprintf("/x%c", 'a'+i), 404)) {
				got = m.Key.Val
			}
		}
		if got != want {
			t.Errorf("%s after the neighbour: a decision for %q, want %q", since, got, want)
		}
	}
}

// Nor is that two of them took turns long ago.
func TestForgottenChange(t *testing.T) {
	e, got := engineWith(t, mustParse(t, perAddressYAML)), ""
	run(e, ev("2001:470:7:7::1", 0, "/typo", 404), ev("2001:470:7:7::2", time.Second, "/tpyo", 404), ev("2001:470:7:7::1", 2*time.Second, "/tyop", 404))
	for i := range 5 {
		for _, m := range run(e, ev("2001:470:7:7::1", 40*time.Hour+time.Duration(i)*time.Second, fmt.Sprintf("/x%c", 'a'+i), 404)) {
			got = m.Key.Val
		}
	}
	if got != "2001:470:7:7::1" {
		t.Errorf("a decision for %q", got)
	}
}

// The bundled scenarios that count by address hold somebody who pretends to be
// another browser each time, whether or not they change their address as well.
func TestNewAddressAndBrowserEachTime(t *testing.T) {
	first := func(address string, path func(i int) string, change func(i int, x string) string) int {
		e := bundled(t)
		for i := range 200 {
			x := ev(change(i, address), time.Duration(i)*300*time.Millisecond, path(i), 404)
			x.Client.CorrelationKey = fmt.Sprint("browser", i)
			if held := acted(run(e, x)); len(held) > 0 {
				return i + 1
			}
		}
		return 0
	}
	word := func(i int) string { return "/" + kitchen[i%24] + kitchen[(i*7+i/24)%24] + ".php" }
	stay := func(_ int, a string) string { return a }
	move := func(i int, a string) string { return fmt.Sprintf("%s%x", a[:len(a)-1], i+1) }
	one, many := first("2001:470:7:7::1", word, stay), first("2001:470:7:7::1", word, move)
	if one == 0 || many != one {
		t.Errorf("held after %d requests from one address, and after %d from as many of a /64", one, many)
	}
}

// A decision by address is for some of its requests only if nothing else counted.
// A scenario that counts sessions has others among them.
func TestPartOfAnAddress(t *testing.T) {
	for groupby, want := range map[string]string{"evt.Client.IP": identity.Embedded, "evt.Client.CorrelationKey": identity.Embedded, "evt.SessionKey": ""} {
		e := engineWith(t, mustParse(t, strings.Replace(perAddressYAML, "distinct:", "groupby: "+groupby+"\ndistinct:", 1)))
		var got []string
		for i := range 5 {
			x := ev("203.0.113.9", time.Duration(i)*time.Second, fmt.Sprintf("/x%c", 'a'+i), 404)
			x.SessionKey, x.Client.Embedded = "s", groupby != "evt.SessionKey" || i == 4
			for _, m := range run(e, x) {
				got = append(got, m.Part)
			}
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s: %q, want %q", groupby, got, want)
		}
	}
}
