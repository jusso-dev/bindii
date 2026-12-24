// Package rollout implements shadow, canary and enforce rollout modes,
// allowlisting of verified good clients, and automatic rollback to shadow
// on abnormal enforcement rates.
package rollout

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
)

// UAEntry allowlists a user agent only from specific networks.
type UAEntry struct {
	Exact  string
	Prefix string
	Nets   []netip.Prefix
}

// Allowlist is an immutable set of allowlist rules.
type Allowlist struct {
	nets  prefixSet
	asns  map[uint32]bool
	paths []string
	uas   []UAEntry
}

// prefixSet answers containment with one map lookup per distinct prefix
// length, so a million-entry CIDR file costs at most 33 (IPv4) or 129
// (IPv6) lookups per check instead of a linear scan.
type prefixSet struct {
	set  map[netip.Prefix]struct{}
	bits [2][]int // distinct lengths for IPv4 and IPv6, longest first
}

func (s *prefixSet) add(p netip.Prefix) {
	if s.set == nil {
		s.set = map[netip.Prefix]struct{}{}
	}
	if _, ok := s.set[p]; ok {
		return
	}
	s.set[p] = struct{}{}
	fam := 0
	if p.Addr().Is6() {
		fam = 1
	}
	for _, b := range s.bits[fam] {
		if b == p.Bits() {
			return
		}
	}
	s.bits[fam] = append(s.bits[fam], p.Bits())
}

func (s *prefixSet) match(ip netip.Addr) (netip.Prefix, bool) {
	fam := 0
	if ip.Is6() {
		fam = 1
	}
	for _, b := range s.bits[fam] {
		p, err := ip.Prefix(b)
		if err != nil {
			continue
		}
		if _, ok := s.set[p]; ok {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// AllowlistSpec is the input to NewAllowlist.
type AllowlistSpec struct {
	CIDRs      []string
	CIDRFiles  []string
	ASNs       []uint32
	ASNFiles   []string
	Paths      []string
	UserAgents []UAEntrySpec
}

// UAEntrySpec is a configured user agent rule.
type UAEntrySpec struct {
	Match string // exact, or prefix when ending in "*"
	CIDRs []string
}

// NewAllowlist parses the spec. CIDR files hold one CIDR or address per
// line with # comments.
func NewAllowlist(s AllowlistSpec) (*Allowlist, error) {
	a := &Allowlist{asns: map[uint32]bool{}}
	for _, c := range s.CIDRs {
		p, err := config.ParsePrefixOrAddr(c)
		if err != nil {
			return nil, err
		}
		a.nets.add(p)
	}
	for _, f := range s.CIDRFiles {
		err := readLines(f, func(line string) error {
			p, err := config.ParsePrefixOrAddr(line)
			if err == nil {
				a.nets.add(p)
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	for _, n := range s.ASNs {
		a.asns[n] = true
	}
	for _, f := range s.ASNFiles {
		err := readLines(f, func(line string) error {
			v := strings.TrimPrefix(strings.ToUpper(line), "AS")
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil || n == 0 {
				return fmt.Errorf("invalid ASN %q", line)
			}
			a.asns[uint32(n)] = true
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	for _, p := range a.nets.bits {
		sortDesc(p)
	}
	a.paths = append(a.paths, s.Paths...)
	for _, u := range s.UserAgents {
		e := UAEntry{}
		if strings.HasSuffix(u.Match, "*") {
			e.Prefix = strings.TrimSuffix(u.Match, "*")
		} else {
			e.Exact = u.Match
		}
		for _, c := range u.CIDRs {
			p, err := config.ParsePrefixOrAddr(c)
			if err != nil {
				return nil, err
			}
			e.Nets = append(e.Nets, p)
		}
		if len(e.Nets) == 0 {
			return nil, fmt.Errorf("user agent %q needs source networks", u.Match)
		}
		a.uas = append(a.uas, e)
	}
	return a, nil
}

func sortDesc(b []int) {
	for i := 1; i < len(b); i++ {
		for j := i; j > 0 && b[j] > b[j-1]; j-- {
			b[j], b[j-1] = b[j-1], b[j]
		}
	}
}

// readLines calls f for each non-empty line of an allowlist file, with #
// comments removed. Files are limited to 64 MiB and 1,000,000 entries.
const maxListBytes = 64 << 20

func readLines(file string, f func(string) error) error {
	fh, err := os.Open(file) // #nosec G304 -- operator supplied path
	if err != nil {
		return err
	}
	defer func() { _ = fh.Close() }()
	// A limit that only stopped reading would cut a line short, and
	// "10.0.0.0/24" can become "10.0.0.0/2".
	if st, err := fh.Stat(); err != nil {
		return err
	} else if st.Size() > maxListBytes {
		return fmt.Errorf("%s is larger than %d MiB", file, maxListBytes>>20)
	}
	sc := bufio.NewScanner(io.LimitReader(fh, maxListBytes))
	n, entries := 0, 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if err := f(line); err != nil {
			return fmt.Errorf("%s line %d: %w", file, n, err)
		}
		entries++
		if entries > 1_000_000 {
			return fmt.Errorf("%s: more than 1,000,000 entries", file)
		}
	}
	return sc.Err()
}

// CleanPath normalises a request path for allowlist matching: dot
// segments are resolved, so /status/../admin never matches /status/. Path
// parameters are dropped and backslashes read as slashes first, because some
// upstreams do so and would serve /admin for /status/..;/admin.
func CleanPath(p string) string {
	if p == "" {
		return "/"
	}
	if strings.ContainsAny(p, ";\\") {
		segs := strings.Split(strings.ReplaceAll(p, "\\", "/"), "/")
		for i, s := range segs {
			segs[i], _, _ = strings.Cut(s, ";")
		}
		p = strings.Join(segs, "/")
	}
	c := path.Clean("/" + p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return c
}

// Overlapping returns the allowlisted networks that overlap p. User-agent
// rules allowlist only matching agents from their networks, so a
// network-wide block may still apply to everyone else there; they do not
// count.
func (a *Allowlist) Overlapping(p netip.Prefix) []netip.Prefix {
	if a == nil {
		return nil
	}
	var out []netip.Prefix
	for q := range a.nets.set {
		if q.Overlaps(p) {
			out = append(out, q)
		}
	}
	return out
}

// Reason explains why a request is allowlisted.
type Reason string

// encodedTwice reports whether a decoded path has more escapes that would
// change where it leads: an upstream that decodes twice reads %252e%252e as
// "..".
func encodedTwice(p string) bool {
	for {
		i := strings.IndexByte(p, '%')
		if i < 0 || len(p) < i+3 {
			return false
		}
		switch strings.ToLower(p[i+1 : i+3]) {
		case "2e", "2f", "5c", "3b", "25": // . / \ ; %
			return true
		}
		p = p[i+1:]
	}
}

// Match reports whether the client or path is allowlisted, and why.
// The path is the decoded request path; it is cleaned before matching.
// User-agent rules only match from their configured networks, so a
// spoofed user agent alone never allowlists anyone.
func (a *Allowlist) Match(c identity.Client, reqPath string) (Reason, bool) {
	if a == nil {
		return "", false
	}
	if len(a.paths) > 0 {
		cp := CleanPath(reqPath)
		whole := !encodedTwice(reqPath)
		for _, p := range a.paths {
			if cp == p || (whole && strings.HasSuffix(p, "/") && strings.HasPrefix(cp, p)) {
				return Reason("path " + p), true
			}
		}
	}
	ip := c.IP.Unmap()
	if ip.IsValid() {
		if n, ok := a.nets.match(ip); ok {
			return Reason("cidr " + n.String()), true
		}
	}
	if c.ASN != 0 && a.asns[c.ASN] {
		return Reason(fmt.Sprintf("asn %d", c.ASN)), true
	}
	for _, u := range a.uas {
		if (u.Exact != "" && c.UserAgent == u.Exact) || (u.Prefix != "" && strings.HasPrefix(c.UserAgent, u.Prefix)) {
			for _, n := range u.Nets {
				if ip.IsValid() && n.Contains(ip) {
					return Reason("user agent from " + n.String()), true
				}
			}
		}
	}
	return "", false
}
