package rollout

import (
	"net/netip"
	"testing"

	"github.com/jusso-dev/bindii/internal/identity"
)

// "*" is the prefix of every user agent, and of none that sends one from
// another network.
func TestAnyUserAgentFromANetwork(t *testing.T) {
	a, err := NewAllowlist(AllowlistSpec{UserAgents: []UAEntrySpec{{Match: "*", CIDRs: []string{"192.0.2.0/24"}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ip, ua string
		want   bool
	}{{"192.0.2.7", "checker/1.0", true}, {"192.0.2.7", "", true}, {"198.51.100.7", "checker/1.0", false}} {
		if _, ok := a.Match(identity.Client{IP: netip.MustParseAddr(c.ip), UserAgent: c.ua}, "/"); ok != c.want {
			t.Errorf("%s from %s: allowlisted %t, want %t", c.ua, c.ip, ok, c.want)
		}
	}
}
