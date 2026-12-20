package client

import (
	"net/netip"
	"sort"
)

// Subtract returns prefixes covering p minus the except prefixes, as a
// minimal list of disjoint prefixes. Bouncers use it for CIDR decisions
// that carry allowlisted exceptions. It returns nil when an exception
// covers p entirely.
func Subtract(p netip.Prefix, except []netip.Prefix) []netip.Prefix {
	p = p.Masked()
	var ex []netip.Prefix
	for _, e := range except {
		e = e.Masked()
		if e.Addr().Is4() != p.Addr().Is4() || !e.Overlaps(p) {
			continue
		}
		if e.Bits() <= p.Bits() {
			return nil // the exception covers all of p
		}
		ex = append(ex, e)
	}
	if len(ex) == 0 {
		return []netip.Prefix{p}
	}
	var out []netip.Prefix
	var walk func(q netip.Prefix)
	walk = func(q netip.Prefix) {
		inside := false
		for _, e := range ex {
			if !e.Overlaps(q) {
				continue
			}
			if e.Bits() <= q.Bits() {
				return // q is excepted
			}
			inside = true
		}
		if !inside {
			out = append(out, q)
			return
		}
		lo, hi := halves(q)
		walk(lo)
		walk(hi)
	}
	walk(p)
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}

// halves splits q into its two child prefixes.
func halves(q netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := q.Bits() + 1
	lo := netip.PrefixFrom(q.Addr(), bits)
	b := q.Addr().AsSlice()
	idx := (bits - 1) / 8
	b[idx] |= 0x80 >> ((bits - 1) % 8)
	hiAddr, _ := netip.AddrFromSlice(b)
	return lo, netip.PrefixFrom(hiAddr, bits)
}

// ParseExcept parses a decision's exceptions, skipping invalid entries.
func ParseExcept(except []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(except))
	for _, s := range except {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}
