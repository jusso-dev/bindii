package bouncer

import (
	"bytes"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// None of the scenarios that come with Bindii blocks: they ask for a challenge or the
// tarpit. A bouncer that only blocks has nothing to do then, and should say so.
func TestBouncersSayWhatTheyLeaveOut(t *testing.T) {
	tarpit, block := d(1, "ip", "203.0.113.1", "tarpit", time.Hour), d(2, "ip", "203.0.113.2", "block", time.Hour)
	logged, shadow := d(3, "ip", "203.0.113.3", "log", time.Hour), d(4, "ip", "203.0.113.4", "tarpit", time.Hour)
	shadow.Shadow = true
	for name, c := range map[string]struct {
		actions []string
		have    []client.Decision
		want    bool
	}{
		"nothing to block":           {nil, []client.Decision{tarpit}, true},
		"the same, by name":          {[]string{"block"}, []client.Decision{tarpit, logged}, true},
		"something to block as well": {nil, []client.Decision{tarpit, block}, false},
		"told to":                    {[]string{"block", "tarpit"}, []client.Decision{tarpit}, false},
		"no decisions":               {nil, nil, false},
		"nothing that is enforced":   {nil, []client.Decision{logged, shadow}, false},
	} {
		var log bytes.Buffer
		m := client.NewMatcher(c.actions...)
		h := reportsLeftOut(m, c.actions, slog.New(slog.NewTextHandler(&log, nil)))
		for range 3 {
			h.Snapshot(c.have)
		}
		h.Apply([]client.Decision{block}, nil)
		if n := strings.Count(log.String(), "--actions"); n > 1 || (n == 1) != c.want {
			t.Errorf("%s: %d warnings, want one: %t\n%s", name, n, c.want, log.String())
		}
		if !m.Blocked(netip.MustParseAddr("203.0.113.2")) {
			t.Errorf("%s: decisions do not get through", name)
		}
	}
}

func TestFirewallAndCloudTakeOtherActions(t *testing.T) {
	ds := []client.Decision{d(1, "ip", "203.0.113.1", "tarpit", time.Hour), d(2, "ip", "203.0.113.2", "block", time.Hour), d(3, "ip", "203.0.113.3", "challenge", time.Hour)}
	for _, c := range []struct {
		actions []string
		want    string
	}{{nil, "203.0.113.2/32"}, {[]string{"block", "tarpit"}, "203.0.113.1/32 203.0.113.2/32"}} {
		b := &memBackend{set: map[netip.Prefix]bool{}}
		fw := NewFirewall(b, false, quiet)
		fw.Actions = c.actions
		fw.Snapshot(ds)
		fw.Stop()
		s := NewCloudSync(&fakeTarget{}, time.Second, false, quiet)
		s.Actions = c.actions
		s.Snapshot(ds)
		cloud := strings.Join(slices.Sorted(slices.Values(s.Desired())), " ")
		var held []string
		for p := range b.set {
			held = append(held, p.String())
		}
		if got := strings.Join(slices.Sorted(slices.Values(held)), " "); got != c.want || cloud != c.want {
			t.Errorf("%v: firewall %s, cloud %s, want %s", c.actions, got, cloud, c.want)
		}
	}
}
