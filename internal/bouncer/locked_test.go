package bouncer

import (
	"context"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// lockedSim is a firewall whose lock somebody else holds: "iptables -w" waits.
type lockedSim struct {
	*firewallSim
	held bool
}

func (l *lockedSim) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	if l.held && name != "ipset" {
		<-ctx.Done()
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return l.firewallSim.Run(ctx, stdin, name, args...)
}

// The sets do not need the lock, so new addresses are blocked all the same.
func TestLoadsTheSetsWhileTheLockIsHeld(t *testing.T) {
	defer func(d time.Duration) { setupTime = d }(setupTime)
	setupTime = 50 * time.Millisecond
	sim := &lockedSim{firewallSim: newFirewallSim()}
	b := &Ipset{Run: sim}
	if err := b.Setup(t.Context()); err != nil {
		t.Fatal(err)
	}
	fw := NewFirewall(b, false, quiet)
	defer fw.Stop()
	sim.held = true
	if fw.Snapshot([]client.Decision{d(1, "ip", "203.0.113.1", "block", time.Hour)}); !sim.blocks("203.0.113.1") {
		t.Error("nobody is blocked while somebody holds the lock")
	}
}
