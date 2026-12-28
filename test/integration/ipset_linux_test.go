//go:build linux && integration

package integration

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/bouncer"
	"github.com/jusso-dev/bindii/pkg/client"
)

// The limits the ipset backend works around are the kernel's, so check them
// against the real thing: the size of a set, the longest timeout, and sets
// left by a version that made them with other parameters.
func TestIpsetBouncerInNamespace(t *testing.T) {
	requireRoot(t)
	for _, bin := range []string{"ipset", "iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			skipOrFail(t, bin+" not installed")
		}
	}
	r := setupNS(t)
	ctx := context.Background()
	header := func(set string) string {
		out, err := r.Run(ctx, "", "ipset", "list", "-t", set)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// A set as an earlier version made it, already blocking an address.
	old := fmt.Sprintf("create %s hash:ip family inet timeout 0\nadd %s 192.0.2.1 timeout 600\n", bouncer.IpsetV4, bouncer.IpsetV4)
	if _, err := r.Run(ctx, old, "ipset", "restore"); err != nil {
		t.Fatal(err)
	}
	b := &bouncer.Ipset{Run: r}
	if err := b.Setup(ctx); err != nil {
		t.Fatalf("setup over an earlier version's set: %v", err)
	}
	if _, err := r.Run(ctx, "", "ipset", "test", bouncer.IpsetV4, "192.0.2.1"); err != nil {
		t.Fatalf("setup dropped an existing block: %v", err)
	}
	if err := b.Setup(ctx); err != nil {
		t.Fatalf("setup is not idempotent: %v", err)
	}

	const n = 70000 // over ipset's default of 65536
	now := time.Now()
	ds := []client.Decision{
		{ID: 1, Scope: "cidr", Value: "198.51.100.0/24", Action: "block", ExpiresAt: now.Add(300 * 24 * time.Hour)},
		{ID: 2, Scope: "ip", Value: "2001:db8::1", Action: "block", ExpiresAt: now.Add(300 * 24 * time.Hour)},
	}
	for i := range n {
		a := netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)})
		ds = append(ds, client.Decision{ID: int64(i + 3), Scope: "ip", Value: a.String(), Action: "block", ExpiresAt: now.Add(300 * 24 * time.Hour)})
	}
	fw := bouncer.NewFirewall(b, false, slog.New(slog.DiscardHandler))
	fw.Snapshot(ds)
	if h := header(bouncer.IpsetV4); !strings.Contains(h, fmt.Sprintf("Number of entries: %d", n)) {
		t.Fatalf("want %d entries:\n%s", n, h)
	}
	for set, addr := range map[string]string{bouncer.IpsetV4Net: "198.51.100.77", bouncer.IpsetV6: "2001:db8::1"} {
		if _, err := r.Run(ctx, "", "ipset", "test", set, addr); err != nil {
			t.Errorf("%s not in %s: %v", addr, set, err)
		}
	}
	fw.Apply(nil, []client.Deleted{{ID: 3}})
	if _, err := r.Run(ctx, "", "ipset", "test", bouncer.IpsetV4, "11.0.0.0"); err == nil {
		t.Error("deleted element remains")
	}
	// Loading other rules leaves the sets, but nothing uses them any more.
	for _, args := range [][]string{{"-F"}, {"-X"}} {
		if _, err := r.Run(ctx, "", "iptables", append([]string{"-w"}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	fw.Snapshot(ds[:2])
	if out, err := r.Run(ctx, "", "iptables", "-w", "-S"); err != nil || !strings.Contains(out, "-A INPUT -j "+bouncer.IptChain) || !strings.Contains(out, "--match-set "+bouncer.IpsetV4+" src -j DROP") {
		t.Errorf("no rules after they were flushed (%v):\n%s", err, out)
	}
	if err := b.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
	if out, _ := r.Run(ctx, "", "ipset", "list", "-n"); strings.Contains(out, "bindii") {
		t.Errorf("sets left after teardown: %s", out)
	}
}
