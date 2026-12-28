// Package rollout implements shadow, canary and enforce rollout modes,
// allowlisting of verified good clients, and automatic rollback to shadow
// on abnormal enforcement rates.
package rollout

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
)

// UAEntry allowlists a user agent only from specific networks.
type UAEntry struct {
	Exact  string
	Prefix string
	Any    bool // every user agent ("*")
	Nets   []netip.Prefix
}

func (e *UAEntry) match(ua string) bool {
	return e.Any || e.Exact != "" && ua == e.Exact || e.Prefix != "" && strings.HasPrefix(ua, e.Prefix)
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
	// ordered holds the set by address, once it is complete, to find the
	// networks inside another without looking at all of them.
	ordered []netip.Prefix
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

// seal makes a complete set ready for match and overlapping.
func (s *prefixSet) seal() {
	for _, b := range s.bits {
		sortDesc(b)
	}
	s.ordered = slices.SortedFunc(maps.Keys(s.set), func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
}

// overlapping returns the networks that contain p, and those inside it.
func (s *prefixSet) overlapping(p netip.Prefix) (out []netip.Prefix) {
	p = p.Masked()
	fam := 0
	if p.Addr().Is6() {
		fam = 1
	}
	for _, b := range s.bits[fam] {
		if b > p.Bits() {
			continue
		}
		if q, err := p.Addr().Prefix(b); err == nil {
			if _, ok := s.set[q]; ok {
				out = append(out, q)
			}
		}
	}
	first, _ := slices.BinarySearchFunc(s.ordered, p.Addr(), func(q netip.Prefix, a netip.Addr) int { return q.Addr().Compare(a) })
	for _, q := range s.ordered[first:] {
		if !p.Contains(q.Addr()) {
			break
		}
		if q.Bits() > p.Bits() {
			out = append(out, q)
		}
	}
	return out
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
	a.nets.seal()
	a.paths = append(a.paths, s.Paths...)
	for _, u := range s.UserAgents {
		e := UAEntry{}
		if strings.HasSuffix(u.Match, "*") {
			e.Prefix = strings.TrimSuffix(u.Match, "*")
			e.Any = e.Prefix == ""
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
	return a.nets.overlapping(p)
}

// Reason explains why a request is allowlisted.
type Reason string

// readings are the paths an upstream may take a request to, cleaned: some
// decode twice, or stop at the first escape that is not one and go on after
// it. With a tab or a line break in it, nobody can say: new URL() and urlsplit()
// drop them, and make ".." of what was none.
type readings struct {
	path [6]string
	n    int // 0 when nobody can say where it leads
}

func readingsOf(reqPath string) (r readings) {
	for r.n < len(r.path) {
		if strings.ContainsAny(reqPath, "\t\r\n") || climbs(reqPath) || namesHost(reqPath) {
			break
		}
		r.path[r.n] = CleanPath(reqPath)
		r.n++
		next := unescape(reqPath)
		if next == reqPath {
			return r
		}
		reqPath = next
	}
	r.n = 0
	return r
}

// climbs reports whether a path has a ".." segment, written in any way that
// some server takes for one. Others do not: /admin/..;/status/ is /status/ to
// one and a page under /admin/ to the next. Clients resolve such segments
// before they send a request.
func climbs(p string) bool {
	if !strings.Contains(p, "..") {
		return false
	}
	for seg := range strings.FieldsFuncSeq(p, func(c rune) bool { return c == '/' || c == '\\' }) {
		// Once decoded, "..?" and "..#" end there for new URL() and urljoin(), and
		// new URL() drops spaces and control characters at the end.
		if i := strings.IndexFunc(seg, func(c rune) bool { return c <= ' ' || c == ';' || c == '?' || c == '#' }); i >= 0 {
			seg = seg[:i]
		}
		if seg == ".." {
			return true
		}
	}
	return false
}

// namesHost reports whether a path begins with two slashes, written in any way.
// Whoever reads //status/admin as a relative reference (RFC 3986, 4.2), as
// new URL(req.url, base) does in Node, takes status for a host, and serves /admin.
// So do /.//status/admin and /;/status/admin, once somebody has cleaned them.
func namesHost(p string) bool {
	if p == "" || p[0] != '/' && p[0] != '\\' {
		return false
	}
	end := strings.IndexAny(p[1:], "/\\")
	if end < 0 {
		return false
	}
	first, _, _ := strings.Cut(p[1:1+end], ";")
	return first == "" || first == "."
}

// match reports whether an entry covers the path however it is read.
func (r *readings) match(entry string) bool {
	for _, p := range r.path[:r.n] {
		if p != entry && (!strings.HasSuffix(entry, "/") || !strings.HasPrefix(p, entry)) {
			return false
		}
	}
	return r.n > 0
}

// unescape decodes what is an escape, and keeps what is not.
func unescape(p string) string {
	if !strings.Contains(p, "%") {
		return p
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] == '%' && i+2 < len(p) {
			if v, err := strconv.ParseUint(p[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(p[i])
	}
	return b.String()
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
		r := readingsOf(reqPath)
		for _, p := range a.paths {
			if r.match(p) {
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
	for i := range a.uas {
		u := &a.uas[i]
		if u.match(c.UserAgent) {
			for _, n := range u.Nets {
				if ip.IsValid() && n.Contains(ip) {
					return Reason("user agent from " + n.String()), true
				}
			}
		}
	}
	return "", false
}
