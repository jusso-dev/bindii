package client

import (
	"net/netip"
	"testing"
	"time"
)

// A link-local client's address comes with the interface it arrived on.
// Decisions never have one, and apply all the same.
func TestMatcherIgnoresZones(t *testing.T) {
	m := NewMatcher()
	m.Snapshot([]Decision{
		{ID: 1, Scope: "ip", Value: "fe80::1", Action: "block", ExpiresAt: time.Now().Add(time.Hour)},
		{ID: 2, Scope: "cidr", Value: "fe80:0:0:7::/64", Action: "block", ExpiresAt: time.Now().Add(time.Hour)},
	})
	for a, want := range map[string]bool{"fe80::1": true, "fe80::1%eth0": true, "fe80::7:0:0:0:5%eth0": true, "fe80::2%eth0": false} {
		if got := m.Blocked(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: blocked = %v, want %v", a, got, want)
		}
	}
}
