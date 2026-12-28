package bouncer

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// firewallSim is what of nft(8), ipset(8) and iptables(8) matters when somebody
// removes the bouncer's tables behind its back: nothing can be added to what is not
// there, and a script applies as a whole or not at all.
type firewallSim struct {
	nft   map[string][]string // by "set NAME" and "chain NAME": elements and rules; nil without the table
	sets  map[string][]string
	rules map[string][]string // of iptables and ip6tables, by "BINARY CHAIN"
}

func newFirewallSim() *firewallSim {
	s := &firewallSim{sets: map[string][]string{}}
	s.flush()
	return s
}

// flush is "nft flush ruleset", with which many configurations for nftables begin,
// or iptables-restore, which leaves the sets alone.
func (s *firewallSim) flush() {
	s.nft = nil
	s.rules = map[string][]string{"iptables INPUT": {}, "iptables FORWARD": {}, "ip6tables INPUT": {}, "ip6tables FORWARD": {}}
}

func (s *firewallSim) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	missing := errors.New("No such file or directory")
	lines := strings.Split(strings.TrimSpace(stdin), "\n")
	switch name {
	case "nft":
		next := map[string][]string{}
		for k, v := range s.nft {
			next[k] = slices.Clone(v)
		}
		there := s.nft != nil
		for _, l := range lines {
			f := strings.Fields(l) // verb kind inet bindii NAME ...
			if f[1] == "table" {
				there = true
				continue
			}
			key := map[string]string{"element": "set", "rule": "chain", "set": "set", "chain": "chain"}[f[1]] + " " + f[4]
			have, ok := next[key]
			if !there || !ok && (f[0] != "add" || f[1] != "set" && f[1] != "chain") {
				return "", missing
			}
			_, body, _ := strings.Cut(l, "{")
			switch {
			case f[0] == "flush":
				have = nil
			case f[1] == "rule":
				have = append(have, strings.Join(f[5:], " "))
			case f[1] == "element":
				for e := range strings.SplitSeq(strings.TrimSuffix(body, "}"), ",") {
					e = strings.Fields(e)[0]
					if have = slices.DeleteFunc(have, func(x string) bool { return x == e }); f[0] == "add" {
						have = append(have, e)
					}
				}
			}
			next[key] = have
		}
		s.nft = next
	case "ipset":
		switch args[0] {
		case "swap":
			s.sets[args[1]], s.sets[args[2]] = s.sets[args[2]], s.sets[args[1]]
		case "destroy":
			delete(s.sets, args[1])
		case "restore":
			for _, l := range lines {
				switch f := strings.Fields(l); f[0] {
				case "create":
					s.sets[f[1]] = append([]string{}, s.sets[f[1]]...)
				case "add":
					s.sets[f[1]] = append(s.sets[f[1]], f[2])
				}
			}
		}
	default: // iptables -w -C CHAIN rule...
		chain := name + " " + args[2]
		have, ok := s.rules[chain]
		rule := strings.TrimPrefix(strings.Join(args[3:], " "), "1 ")
		switch {
		case args[1] == "-N":
			s.rules[chain] = have
		case !ok, args[1] == "-C" && !slices.Contains(have, rule):
			return "", missing
		case args[1] != "-C":
			s.rules[chain] = append(have, rule)
		}
	}
	return "", nil
}

// blocks reports whether packets from an IPv4 address would be dropped.
func (s *firewallSim) blocks(addr string) bool {
	return slices.Contains(s.nft["set blocked_v4"], addr) && slices.Contains(s.nft["chain input"], "ip saddr @blocked_v4 drop") ||
		slices.Contains(s.sets[IpsetV4], addr) && slices.Contains(s.rules["iptables INPUT"], "-j "+IptChain) &&
			slices.Contains(s.rules["iptables "+IptChain], "-m set --match-set "+IpsetV4+" src -j DROP")
}

// Whoever restarts the service of the system's firewall, or loads its rules again,
// removes those of the bouncer with them.
func TestBlocksAgainAfterTheFirewallWasFlushed(t *testing.T) {
	first, second := d(1, "ip", "203.0.113.1", "block", time.Hour), d(2, "ip", "203.0.113.2", "block", time.Hour)
	for name, backend := range map[string]func(Runner) Backend{
		"nftables": func(r Runner) Backend { return &Nft{Run: r} },
		"ipset":    func(r Runner) Backend { return &Ipset{Run: r} },
	} {
		sim := newFirewallSim()
		b := backend(sim)
		if err := b.Setup(t.Context()); err != nil {
			t.Fatal(name, err)
		}
		fw := NewFirewall(b, false, quiet)
		defer fw.Stop()
		if fw.Snapshot([]client.Decision{first}); !sim.blocks("203.0.113.1") {
			t.Fatalf("%s: setup: not blocked: %+v", name, sim)
		}
		sim.flush()
		if sim.blocks("203.0.113.1") {
			t.Fatalf("%s: setup: still blocked: %+v", name, sim)
		}
		if name == "nftables" { // which notices with the next decision
			if fw.Apply([]client.Decision{second}, nil); !sim.blocks("203.0.113.1") || !sim.blocks("203.0.113.2") {
				t.Errorf("%s: a decision after the flush does not bring the table back: %+v", name, sim)
			}
			sim.flush()
		}
		if fw.Snapshot([]client.Decision{first, second}); !sim.blocks("203.0.113.1") || !sim.blocks("203.0.113.2") {
			t.Errorf("%s: the next snapshot after the flush blocks nobody: %+v", name, sim)
		}
	}
}
