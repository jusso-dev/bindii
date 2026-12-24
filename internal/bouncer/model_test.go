package bouncer

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// nftSim runs nft scripts as the kernel does: a script applies as a whole or
// not at all, an interval set refuses overlapping elements, adding an
// element that exists changes nothing, and deleting one that does not is an
// error. Elements time out.
type nftSim struct {
	now  func() time.Time
	sets map[string]map[netip.Prefix]time.Time
	fail int // refuse this many scripts
}

func (s *nftSim) Run(_ context.Context, script, _ string, _ ...string) (string, error) {
	if s.fail > 0 {
		s.fail--
		return "", errors.New("Operation not permitted")
	}
	next := map[string]map[netip.Prefix]time.Time{}
	for name, set := range s.sets {
		next[name] = map[netip.Prefix]time.Time{}
		for p, exp := range set {
			if exp.After(s.now()) {
				next[name][p] = exp
			}
		}
	}
	for line := range strings.Lines(script) {
		f := strings.Fields(line)
		if f[0] == "flush" && f[1] == "set" {
			next[f[4]] = map[netip.Prefix]time.Time{}
			continue
		}
		if len(f) < 6 || f[1] != "element" {
			continue // tables, chains and rules
		}
		set := next[f[4]]
		body := strings.TrimSuffix(strings.TrimSpace(strings.SplitN(line, "{", 2)[1]), "}")
		for item := range strings.SplitSeq(body, ",") {
			e := strings.Fields(item)
			p, err := netip.ParsePrefix(e[0])
			if err != nil {
				a := netip.MustParseAddr(e[0])
				p = netip.PrefixFrom(a, a.BitLen())
			}
			if strings.HasSuffix(f[4], "_nets") == p.IsSingleIP() {
				return "", fmt.Errorf("%s in %s", p, f[4])
			}
			_, exists := set[p]
			if f[0] == "delete" {
				if !exists {
					return "", fmt.Errorf("delete %s: No such file or directory", p)
				}
				delete(set, p)
				continue
			}
			if exists {
				continue
			}
			for q := range set {
				if q.Overlaps(p) {
					return "", fmt.Errorf("%s: conflicting intervals specified (%s)", p, q)
				}
			}
			exp := s.now().Add(1000 * time.Hour)
			if len(e) == 3 {
				secs, _ := strconv.Atoi(strings.TrimSuffix(e[2], "s"))
				exp = s.now().Add(time.Duration(secs) * time.Second)
			}
			set[p] = exp
		}
	}
	s.sets = next
	return "", nil
}

func (s *nftSim) blocks(a netip.Addr) bool {
	for _, set := range s.sets {
		for p, exp := range set {
			if exp.After(s.now()) && p.Contains(a) {
				return true
			}
		}
	}
	return false
}

// TestBouncersAgainstModel feeds random snapshots and deltas, with refused
// kernel updates in between, to the nftables bouncer and to the matcher the
// HTTP bouncers use, and compares both, for every address in a small
// network, with a plain reading of the decisions held.
func TestBouncersAgainstModel(t *testing.T) {
	seeds := 60
	if s := os.Getenv("MODEL_SEEDS"); s != "" {
		if _, err := fmt.Sscan(s, &seeds); err != nil {
			t.Fatal(err)
		}
	}
	var probes []netip.Addr
	for i := range 32 {
		probes = append(probes, netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", i)))
	}
	for seed := range seeds {
		r := rand.New(rand.NewPCG(uint64(seed), 3)) // #nosec G404 -- repeatable test input
		// The matcher reads the real clock, so expiry is for the firewall
		// only: its clock runs ahead.
		start := time.Now().Truncate(time.Second)
		now := start
		clock := func() time.Time { return now }
		sim := &nftSim{now: clock, sets: map[string]map[netip.Prefix]time.Time{"blocked_v4": {}, "blocked_v6": {}, "blocked_v4_nets": {}, "blocked_v6_nets": {}}}
		fw := NewFirewall(&Nft{Run: sim}, false, quiet)
		fw.Now = clock
		m := client.NewMatcher()
		held := map[int64]client.Decision{}
		var trace []string
		decision := func(id int64) client.Decision {
			d := client.Decision{ID: id, Scope: "ip", Action: "block", Shadow: r.IntN(12) == 0, CreatedAt: now,
				ExpiresAt: now.Add(time.Duration(60+r.IntN(600)) * time.Second)}
			if r.IntN(8) == 0 {
				d.Action = "tarpit"
			}
			a := probes[r.IntN(len(probes))]
			d.Value = a.String()
			if r.IntN(2) == 0 {
				d.Scope, d.Value = "cidr", netip.PrefixFrom(a, a.BitLen()-r.IntN(6)).Masked().String()
				for range r.IntN(3) {
					x := probes[r.IntN(len(probes))]
					d.Except = append(d.Except, netip.PrefixFrom(x, x.BitLen()-r.IntN(3)).Masked().String())
				}
			}
			return d
		}
		nextID := int64(1)
		for range 150 {
			switch k := r.IntN(20); {
			case k == 0:
				held = map[int64]client.Decision{}
				var list []client.Decision
				for range r.IntN(12) {
					d := decision(nextID)
					nextID++
					held[d.ID] = d
					list = append(list, d)
				}
				fw.Snapshot(list)
				m.Snapshot(list)
				trace = append(trace, fmt.Sprintf("snapshot %+v", list))
			case k < 4:
				sim.fail = r.IntN(4) // the next updates
				trace = append(trace, fmt.Sprint("the kernel refuses ", sim.fail))
				continue
			case k < 7:
				now = now.Add(time.Duration(r.IntN(200)) * time.Second)
				trace = append(trace, "time passes")
			default:
				var added []client.Decision
				var deleted []client.Deleted
				for _, id := range slices.Sorted(maps.Keys(held)) {
					if r.IntN(5) == 0 && len(deleted) < 3 {
						deleted = append(deleted, client.Deleted{ID: id, Scope: held[id].Scope, Value: held[id].Value})
					}
				}
				for _, x := range deleted {
					delete(held, x.ID)
				}
				for range r.IntN(4) {
					id := nextID
					if len(held) > 0 && r.IntN(4) == 0 { // changed: renewed, or its exceptions differ
						ids := slices.Sorted(maps.Keys(held))
						id = ids[r.IntN(len(ids))]
					}
					d := decision(id)
					nextID++
					held[id] = d
					added = append(added, d)
				}
				fw.Apply(added, deleted)
				m.Apply(added, deleted)
				trace = append(trace, fmt.Sprintf("add %+v delete %+v", added, deleted))
			}
			// What the timer does, after a failure or before an expiry.
			fw.mu.Lock()
			for fw.reconcileLocked(context.Background()); fw.stale; {
				fw.reconcileLocked(context.Background())
			}
			fw.mu.Unlock()

			for _, a := range probes {
				inForce, listed := false, false
				for _, d := range held {
					if d.Shadow || d.Action != "block" || !contains(d, a) {
						continue
					}
					listed = true
					// The last second does not count: a kernel timeout is in
					// whole seconds.
					inForce = inForce || d.ExpiresAt.Sub(now) > time.Second
				}
				if got := sim.blocks(a); got != inForce {
					t.Fatalf("seed %d: firewall blocks %s: %v, want %v\nheld: %+v\nkernel: %v\n%s", seed, a, got, inForce, held, sim.sets, strings.Join(trace[max(0, len(trace)-6):], "\n"))
				}
				if got := m.Blocked(a); got != listed {
					t.Fatalf("seed %d: matcher blocks %s: %v, want %v\nheld: %+v\n%s", seed, a, got, listed, held, strings.Join(trace[max(0, len(trace)-6):], "\n"))
				}
			}
		}
		fw.Stop()
	}
}

func contains(d client.Decision, a netip.Addr) bool {
	if d.Scope == "ip" {
		return d.Value == a.String()
	}
	for _, x := range d.Except {
		if netip.MustParsePrefix(x).Contains(a) {
			return false
		}
	}
	return netip.MustParsePrefix(d.Value).Contains(a)
}
