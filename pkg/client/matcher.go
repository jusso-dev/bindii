package client

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Matcher answers whether an IP is blocked by ip and cidr decisions. It
// implements Handler, so it can be fed directly by a Client. Lookups are a
// map hit per distinct prefix length.
type Matcher struct {
	// Actions selects which actions count (default: block only).
	Actions map[string]bool
	// AllowBroad permits CIDRs shorter than /16 (IPv4) or /32 (IPv6), as
	// the firewall bouncers do.
	AllowBroad bool

	mu    sync.RWMutex
	byID  map[int64]Decision
	ips   map[netip.Addr]map[int64]time.Time
	nets  map[netip.Prefix]map[int64]time.Time
	bits4 []int
	bits6 []int
}

// NewMatcher returns a matcher for the given actions (block when empty).
func NewMatcher(actions ...string) *Matcher {
	m := &Matcher{Actions: map[string]bool{}}
	if len(actions) == 0 {
		actions = []string{"block"}
	}
	for _, a := range actions {
		m.Actions[a] = true
	}
	m.reset()
	return m
}

func (m *Matcher) reset() {
	m.byID = map[int64]Decision{}
	m.ips = map[netip.Addr]map[int64]time.Time{}
	m.nets = map[netip.Prefix]map[int64]time.Time{}
	m.bits4, m.bits6 = nil, nil
}

// Snapshot implements Handler.
func (m *Matcher) Snapshot(ds []Decision) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reset()
	for _, d := range ds {
		m.addLocked(d)
	}
}

// Apply implements Handler.
func (m *Matcher) Apply(added []Decision, deleted []Deleted) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range deleted {
		m.removeLocked(x.ID)
	}
	for _, d := range added {
		m.removeLocked(d.ID)
		m.addLocked(d)
	}
}

func (m *Matcher) addLocked(d Decision) {
	if d.Shadow || !m.Actions[d.Action] {
		return
	}
	switch d.Scope {
	case "ip":
		a, err := netip.ParseAddr(d.Value)
		if err != nil {
			return
		}
		a = a.Unmap()
		if m.ips[a] == nil {
			m.ips[a] = map[int64]time.Time{}
		}
		m.ips[a][d.ID] = d.ExpiresAt
	case "cidr":
		p, err := netip.ParsePrefix(d.Value)
		if err != nil {
			return
		}
		p = p.Masked()
		if !m.AllowBroad && ((p.Addr().Is4() && p.Bits() < 16) || (p.Addr().Is6() && p.Bits() < 32)) {
			return
		}
		parts := Subtract(p, ParseExcept(d.Except))
		if len(parts) == 0 {
			return
		}
		for _, q := range parts {
			if m.nets[q] == nil {
				m.nets[q] = map[int64]time.Time{}
				if q.Addr().Is4() {
					m.bits4 = addBits(m.bits4, q.Bits())
				} else {
					m.bits6 = addBits(m.bits6, q.Bits())
				}
			}
			m.nets[q][d.ID] = d.ExpiresAt
		}
	default:
		return
	}
	m.byID[d.ID] = d
}

func addBits(b []int, n int) []int {
	for _, x := range b {
		if x == n {
			return b
		}
	}
	b = append(b, n)
	sort.Sort(sort.Reverse(sort.IntSlice(b)))
	return b
}

func (m *Matcher) removeLocked(id int64) {
	d, ok := m.byID[id]
	if !ok {
		return
	}
	delete(m.byID, id)
	switch d.Scope {
	case "ip":
		a, _ := netip.ParseAddr(d.Value)
		a = a.Unmap()
		delete(m.ips[a], id)
		if len(m.ips[a]) == 0 {
			delete(m.ips, a)
		}
	case "cidr":
		p, _ := netip.ParsePrefix(d.Value)
		for _, q := range Subtract(p.Masked(), ParseExcept(d.Except)) {
			delete(m.nets[q], id)
			if len(m.nets[q]) == 0 {
				delete(m.nets, q)
			}
		}
	}
}

func live(set map[int64]time.Time, now time.Time) bool {
	for _, exp := range set {
		if exp.After(now) {
			return true
		}
	}
	return false
}

// Blocked reports whether ip is covered by an active decision.
func (m *Matcher) Blocked(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if live(m.ips[ip], now) {
		return true
	}
	bits := m.bits4
	if ip.Is6() {
		bits = m.bits6
	}
	for _, b := range bits {
		if p, err := ip.Prefix(b); err == nil && live(m.nets[p], now) {
			return true
		}
	}
	return false
}

// Len returns the number of decisions held.
func (m *Matcher) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.byID)
}
