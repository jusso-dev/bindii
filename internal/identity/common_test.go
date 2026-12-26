package identity

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func commonCorrelator(maxKeys int) *Correlator {
	c := NewCorrelator([]byte("0123456789abcdef"), 24*time.Hour, 50, 10*time.Minute, maxKeys)
	now := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { return now }
	return c
}

// inNet returns the n-th address of a network with the given IPv6 /64.
func inNet(network uint32, n uint64) netip.Addr {
	var a [16]byte
	binary.BigEndian.PutUint32(a[:4], 0x20010db8)
	binary.BigEndian.PutUint32(a[4:8], network)
	binary.BigEndian.PutUint64(a[8:], n)
	return netip.AddrFrom16(a)
}

// Every IPv6 host has a /64 of addresses of its own. Using many of them must
// not make its fingerprint look like that of a popular browser, which would
// take it out of correlation.
func TestOneIPv6HostIsNotPopular(t *testing.T) {
	c := commonCorrelator(1000)
	for n := range uint64(500) {
		if c.Observe("one host", inNet(7, n)) {
			t.Fatalf("a fingerprint seen from %d addresses of one /64 is common", n+1)
		}
	}
	common := false
	for n := range uint32(60) {
		common = c.Observe("a browser", inNet(n, 1))
	}
	if !common {
		t.Fatal("a fingerprint seen from 60 networks is not common")
	}
}

// A client can invent any number of fingerprints. That must not push out what
// is known about a popular one: decisions made about whoever imitates it would
// then apply to everybody who has it.
func TestInventedFingerprintsKeepPopularOnes(t *testing.T) {
	c := commonCorrelator(320)
	for n := range uint32(60) {
		c.Observe("a browser", inNet(n, 1))
	}
	attacker := netip.MustParseAddr("203.0.113.5")
	for n := range 5000 {
		c.Observe(fmt.Sprint("invented ", n), attacker)
		if !c.Observe("a browser", inNet(3, 1)) {
			t.Fatalf("no longer common after %d invented fingerprints", n+1)
		}
	}
	if n := len(c.tracker.keys); n > 320 {
		t.Fatalf("%d keys tracked, more than 320", n)
	}
}

// On an internal network one /64 holds many people. Nobody outside can have
// such an address, so each counts there.
func TestPeopleOnAnInternalNetworkCountOneByOne(t *testing.T) {
	c := commonCorrelator(1000)
	common := false
	for n := range 60 {
		common = c.Observe("a browser", netip.MustParseAddr(fmt.Sprintf("fd12:3456:789a:1::%x", n+1)))
	}
	if !common {
		t.Error("a fingerprint of 60 people on an internal network is not common")
	}
}

func TestHostNet(t *testing.T) {
	for a, want := range map[string]string{
		"192.0.2.7": "192.0.2.7/32", "::ffff:192.0.2.7": "192.0.2.7/32", "10.0.0.1": "10.0.0.1/32",
		"2001:db8:0:1:2:3:4:5": "2001:db8:0:1::/64", "fd12::1": "fd12::1/128", "fe80::1%eth0": "fe80::1/128", "::1": "::1/128",
		// IPv4 clients of an application that has IPv6 only.
		"64:ff9b::c000:207": "64:ff9b::c000:207/128", "64:ff9b:1::c000:207": "64:ff9b:1::c000:207/128",
	} {
		if got := HostNet(netip.MustParseAddr(a)).String(); got != want {
			t.Errorf("%s: %s, want %s", a, got, want)
		}
	}
	if HostNet(netip.Addr{}).IsValid() {
		t.Error("no address has a network")
	}
}
