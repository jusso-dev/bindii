//go:build linux && integration

// Package integration holds privileged and external-service tests. Run
// with: sudo -E go test -tags integration ./test/integration/
package integration

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/bouncer"
	"github.com/jusso-dev/bindii/pkg/client"
)

// inNetns runs the test body in a fresh network namespace, so the host
// firewall is never touched.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		skipOrFail(t, "needs root (CAP_NET_ADMIN)")
	}
}

type nsRunner struct{ ns string }

func (r nsRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	return bouncer.ExecRunner{}.Run(ctx, stdin, "ip", append([]string{"netns", "exec", r.ns, name}, args...)...)
}

func setupNS(t *testing.T) nsRunner {
	t.Helper()
	ns := "bindii-test-" + strings.ReplaceAll(t.Name(), "/", "-")
	if out, err := exec.Command("ip", "netns", "add", ns).CombinedOutput(); err != nil {
		skipOrFail(t, fmt.Sprintf("cannot create network namespace: %v %s", err, out))
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	return nsRunner{ns: ns}
}

func list(t *testing.T, r nsRunner) string {
	t.Helper()
	out, _ := r.Run(context.Background(), "", "nft", "list", "table", "inet", bouncer.NftTable)
	return out
}

func TestNftBouncerInNamespace(t *testing.T) {
	requireRoot(t)
	if _, err := exec.LookPath("nft"); err != nil {
		skipOrFail(t, "nft not installed")
	}
	r := setupNS(t)
	ctx := context.Background()
	n := &bouncer.Nft{Run: r, Priority: -10}
	if err := n.Setup(ctx); err != nil {
		t.Fatal(err)
	}
	// A rule outside our table must survive everything we do.
	if _, err := r.Run(ctx, "", "nft", "add", "table", "inet", "operator"); err != nil {
		t.Fatal(err)
	}
	fw := bouncer.NewFirewall(n, false, slog.New(slog.DiscardHandler))
	now := time.Now()
	fw.Snapshot([]client.Decision{
		{ID: 1, Scope: "ip", Value: "203.0.113.1", Action: "block", ExpiresAt: now.Add(time.Hour)},
		{ID: 2, Scope: "cidr", Value: "198.51.100.0/24", Action: "block", ExpiresAt: now.Add(time.Hour)},
		{ID: 3, Scope: "ip", Value: "2001:db8::1", Action: "block", ExpiresAt: now.Add(time.Hour)},
		{ID: 4, Scope: "ip", Value: "203.0.113.2", Action: "block", ExpiresAt: now.Add(2 * time.Second)},
		{ID: 5, Scope: "cidr", Value: "10.0.0.0/8", Action: "block", ExpiresAt: now.Add(time.Hour)},
	})
	got := list(t, r)
	for _, want := range []string{"203.0.113.1", "198.51.100.0/24", "2001:db8::1", "203.0.113.2"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s:\n%s", want, got)
		}
	}
	if strings.Contains(got, "10.0.0.0/8") {
		t.Fatal("broad CIDR inserted")
	}
	// Kernel timeouts expire elements even without the bouncer.
	time.Sleep(3 * time.Second)
	if strings.Contains(list(t, r), "203.0.113.2") {
		t.Fatal("element did not expire")
	}
	fw.Apply(nil, []client.Deleted{{ID: 1}})
	if strings.Contains(list(t, r), "203.0.113.1 ") {
		t.Fatal("deleted element remains")
	}
	// Overlapping CIDRs in one batch are applied (collapsed), not rejected.
	fw.Apply([]client.Decision{
		{ID: 10, Scope: "cidr", Value: "10.1.0.0/16", Action: "block", ExpiresAt: now.Add(time.Hour)},
		{ID: 11, Scope: "cidr", Value: "10.1.2.0/24", Action: "block", ExpiresAt: now.Add(2 * time.Hour)},
	}, nil)
	if !strings.Contains(list(t, r), "10.1.0.0/16") {
		t.Fatalf("overlapping batch not applied:\n%s", list(t, r))
	}
	fw.Apply(nil, []client.Deleted{{ID: 10}})
	if got := list(t, r); !strings.Contains(got, "10.1.2.0/24") || strings.Contains(got, "10.1.0.0/16") {
		t.Fatalf("covered prefix not restored:\n%s", got)
	}
	// Extending a decision refreshes the kernel timeout.
	fw.Apply([]client.Decision{{ID: 2, Scope: "cidr", Value: "198.51.100.0/24", Action: "block", ExpiresAt: now.Add(5 * time.Hour)}}, nil)
	if got := list(t, r); !strings.Contains(got, "198.51.100.0/24 timeout 5h") && !strings.Contains(got, "198.51.100.0/24 timeout 4h59m") {
		t.Fatalf("timeout not refreshed:\n%s", list(t, r))
	}
	// Restart recovery: setup keeps existing elements (no fail-open gap),
	// and the next snapshot replaces them.
	n2 := &bouncer.Nft{Run: r, Priority: -10}
	if err := n2.Setup(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(list(t, r), "198.51.100.0/24") {
		t.Fatal("setup on restart dropped existing elements")
	}
	if err := n2.Setup(ctx); err != nil {
		t.Fatalf("setup is not idempotent: %v", err)
	}
	bouncer.NewFirewall(n2, false, slog.New(slog.DiscardHandler)).Snapshot([]client.Decision{
		{ID: 2, Scope: "cidr", Value: "198.51.100.0/24", Action: "block", ExpiresAt: now.Add(time.Hour)},
	})
	if !strings.Contains(list(t, r), "198.51.100.0/24") {
		t.Fatal("restart recovery")
	}
	// Loading a configuration that begins with "flush ruleset" takes the table away.
	if _, err := r.Run(ctx, "flush ruleset\nadd table inet operator\n", "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	fw.Apply([]client.Decision{{ID: 12, Scope: "ip", Value: "203.0.113.12", Action: "block", ExpiresAt: now.Add(time.Hour)}}, nil)
	if got := list(t, r); !strings.Contains(got, "203.0.113.12") || !strings.Contains(got, "198.51.100.0/24") || !strings.Contains(got, "@blocked_v4 drop") {
		t.Fatalf("nobody is blocked after the ruleset was flushed:\n%s", got)
	}
	if err := n2.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
	all, _ := r.Run(ctx, "", "nft", "list", "tables")
	if strings.Contains(all, "inet bindii") || !strings.Contains(all, "inet operator") {
		t.Fatalf("uninstall must remove only our table:\n%s", all)
	}
}
