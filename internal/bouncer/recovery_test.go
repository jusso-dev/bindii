package bouncer

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// Tests of bouncers after failures, restarts and at the limits of what they
// drive.

// ipsetSim models the limits of ipset(8) that matter here.
// ipsetSim is an in-memory ipset with the limits documented in ipset(8):
// timeouts up to 2147483 seconds, and maxelem 65536 unless create sets it.
type ipsetSim struct {
	sets map[string]map[string]bool
	max  map[string]int
}

func newIpsetSim() *ipsetSim {
	return &ipsetSim{sets: map[string]map[string]bool{}, max: map[string]int{}}
}

func (s *ipsetSim) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	if name != "ipset" {
		return "", nil
	}
	switch args[0] {
	case "swap":
		s.sets[args[1]], s.sets[args[2]] = s.sets[args[2]], s.sets[args[1]]
	case "destroy":
		delete(s.sets, args[1])
	case "restore":
		for n, line := range strings.Split(strings.TrimSpace(stdin), "\n") {
			f := strings.Fields(line)
			opt := func(k string) (int, bool) {
				for i := range f {
					if f[i] == k && i+1 < len(f) {
						v, _ := strconv.Atoi(f[i+1])
						return v, true
					}
				}
				return 0, false
			}
			if t, ok := opt("timeout"); ok && t > 2147483 {
				return "", fmt.Errorf("ipset: error in line %d: '%d' is out of range 0-2147483", n+1, t)
			}
			switch f[0] {
			case "create":
				if s.sets[f[1]] == nil {
					s.sets[f[1]], s.max[f[1]] = map[string]bool{}, 65536
					if m, ok := opt("maxelem"); ok {
						s.max[f[1]] = m
					}
				}
			case "flush":
				s.sets[f[1]] = map[string]bool{}
			case "add":
				if !s.sets[f[1]][f[2]] && len(s.sets[f[1]]) >= s.max[f[1]] {
					return "", fmt.Errorf("ipset: error in line %d: Hash is full, cannot add more elements", n+1)
				}
				s.sets[f[1]][f[2]] = true
			case "del":
				delete(s.sets[f[1]], f[2])
			}
		}
	}
	return "", nil
}

// memBackend is a firewall that fails its next few operations.
// memBackend is a firewall that can fail for a while. A failed call
// changes nothing, like a rejected nft transaction.
type memBackend struct {
	set  map[netip.Prefix]bool
	fail int
}

func (m *memBackend) Update(_ context.Context, rm, add []Element) error {
	if m.fail > 0 {
		m.fail--
		return errors.New("transient")
	}
	for _, e := range rm {
		delete(m.set, e.Prefix)
	}
	for _, e := range add {
		m.set[e.Prefix] = true
	}
	return nil
}

func (m *memBackend) Replace(_ context.Context, es []Element) error {
	if m.fail > 0 {
		m.fail--
		return errors.New("transient")
	}
	m.set = map[netip.Prefix]bool{}
	for _, e := range es {
		m.set[e.Prefix] = true
	}
	return nil
}

func (m *memBackend) Name() string                   { return "mem" }
func (m *memBackend) Setup(context.Context) error    { return nil }
func (m *memBackend) Teardown(context.Context) error { return nil }

type smallTarget struct{ fakeTarget }

func (*smallTarget) Max() int { return 100 }

// One decision longer than ipset allows must not fail the whole load.
func TestIpsetTimeoutLimit(t *testing.T) {
	sim := newIpsetSim()
	b := &Ipset{Run: sim}
	if err := b.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	fw := NewFirewall(b, false, quiet)
	fw.Snapshot([]client.Decision{
		d(1, "ip", "203.0.113.1", "block", time.Hour),
		d(2, "ip", "203.0.113.2", "block", 30*24*time.Hour),
	})
	if !sim.sets[IpsetV4]["203.0.113.1"] {
		t.Fatalf("the 1h block is not in the firewall because another decision lasts 30 days: %v", sim.sets[IpsetV4])
	}
}

func TestIpsetSetSize(t *testing.T) {
	sim := newIpsetSim()
	b := &Ipset{Run: sim}
	if err := b.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	fw := NewFirewall(b, false, quiet)
	ds := []client.Decision{d(1, "cidr", "198.51.100.0/24", "block", time.Hour)}
	for i := 0; i < 65537; i++ {
		ds = append(ds, d(int64(i+2), "ip", netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)}).String(), "block", time.Hour))
	}
	fw.Snapshot(ds)
	if n4, nets := len(sim.sets[IpsetV4]), len(sim.sets[IpsetV4Net]); n4 == 0 || nets == 0 {
		t.Fatalf("65537 addresses wanted; firewall holds %d addresses and %d networks", n4, nets)
	}
}

// A removal that failed must not be forgotten.
func TestUnblockSurvivesTransientFailure(t *testing.T) {
	b := &memBackend{set: map[netip.Prefix]bool{}}
	fw := NewFirewall(b, false, quiet)
	fw.Snapshot([]client.Decision{d(1, "ip", "203.0.113.1", "block", time.Hour)})
	b.fail = 3 // Update, then the fallback Replace, twice
	fw.Apply(nil, []client.Deleted{{ID: 1}})
	// The firewall works again; an unrelated decision arrives.
	fw.Apply([]client.Decision{d(2, "ip", "203.0.113.2", "block", time.Hour)}, nil)
	if b.set[netip.MustParsePrefix("203.0.113.1/32")] {
		t.Fatalf("deleted decision is still blocked after the firewall recovered: %v", b.set)
	}
}

// Until Bindii has answered, there is nothing to compare the remote list
// with.
func TestCloudSyncWaitsForSnapshot(t *testing.T) {
	m := &cfMock{items: map[string]cfItem{"a": {ID: "a", IP: "203.0.113.1", Comment: "bindii"}}}
	srv := httptest.NewServer(m.handler(t))
	defer srv.Close()
	cf := &Cloudflare{Account: "acc", ListID: "list", Token: "tok", BaseURL: srv.URL, HTTP: srv.Client(), Limit: 100, Comment: "bindii"}
	s := NewCloudSync(cf, 20*time.Millisecond, false, quiet)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx) // no Snapshot yet: Bindii is unreachable
	time.Sleep(500 * time.Millisecond)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.items) != 1 {
		t.Fatalf("blocked addresses removed from the edge before any snapshot; calls: %v", m.calls)
	}
}

func TestCloudLimitSelectionIsStable(t *testing.T) {
	s := NewCloudSync(&smallTarget{}, time.Second, false, quiet)
	now := time.Now()
	var ds []client.Decision
	for i := 0; i < 1000; i++ {
		ds = append(ds, client.Decision{ID: int64(i + 1), Scope: "ip", Value: fmt.Sprintf("11.0.%d.%d", i/250, i%250), Action: "block",
			Origin: "feed", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	}
	s.Snapshot(ds)
	a, b := s.Desired(), s.Desired()
	sort.Strings(a)
	sort.Strings(b)
	if add, remove := diff(a, b); len(add)+len(remove) > 0 {
		t.Fatalf("no decision changed, yet the next sync adds %d and removes %d of %d addresses", len(add), len(remove), len(a))
	}
}

func TestForwardAuthClientAddressWithPort(t *testing.T) {
	m := client.NewMatcher()
	m.Snapshot([]client.Decision{d(1, "ip", "203.0.113.7", "block", time.Hour)})
	h := &CheckHandler{Matcher: m, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, Headers: DefaultHeaders}
	r := httptest.NewRequest("GET", "/check", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Forwarded-For", "203.0.113.7:51234")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		ip, _ := h.ClientIP(r)
		t.Fatalf("blocked client allowed: status %d, address resolved to %s", w.Code, ip)
	}
}

// The package's pre-remove script does not know which --backend the bouncer
// ran with, so "auto" must clean up all of them.
func TestUninstallCleansEveryBackend(t *testing.T) {
	r := &recorder{fail: map[string]bool{"nft delete table": true, " -D ": true}}
	ctx := context.Background()
	if err := (&Ipset{Run: r}).Setup(ctx); err != nil {
		t.Fatal(err)
	}
	r.reset()
	if _, err := Uninstall(ctx, r, "auto"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.all(), "ipset destroy "+IpsetV4) {
		t.Errorf("uninstall succeeded without removing the ipsets; it ran:\n%s", r.all())
	}
}

// The sets are removed after Stop, so nothing may write to them any more.
func TestStoppedFirewallDoesNotRetry(t *testing.T) {
	b := &memBackend{set: map[netip.Prefix]bool{}, fail: 2}
	fw := NewFirewall(b, false, quiet)
	fw.Snapshot([]client.Decision{d(1, "ip", "203.0.113.1", "block", time.Hour)}) // fails, and schedules a retry
	if fw.timer == nil {
		t.Fatal("no retry scheduled")
	}
	fw.Stop()
	if fw.timer != nil {
		t.Fatal("retry still scheduled")
	}
}
