package identity

import (
	"net/netip"
	"testing"
	"time"
)

// How many addresses use a fingerprint is known whatever the threshold for a
// common one, also if that is turned off, and only within the window.
func TestAddressesOfAFingerprint(t *testing.T) {
	for _, threshold := range []int{0, 2, 50} {
		c := NewCorrelator(nil, 24*time.Hour, threshold, 10*time.Minute, 1000)
		now := time.Unix(1_800_000_000, 0)
		c.now = func() time.Time { return now }
		for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.1", "2001:470:1:2::a", "2001:470:1:2::b"} {
			if common := c.ObserveInputs("k", "inputs", netip.MustParseAddr(ip)); common && threshold != 2 {
				t.Errorf("threshold %d: common at %s", threshold, ip)
			}
		}
		if n := c.Addresses("k"); n != 3 {
			t.Errorf("threshold %d: %d addresses, want 3", threshold, n)
		}
		now = now.Add(11 * time.Minute)
		if n := c.Addresses("k") + c.Addresses("other"); n != 0 {
			t.Errorf("threshold %d: %d addresses after the window", threshold, n)
		}
	}
}
