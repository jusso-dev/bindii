package proxy

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
)

// A decision carries a limited number of exceptions. The operator has to hear that
// clients they have allowed are blocked at the firewall all the same.
func TestTooManyExceptionsAreReported(t *testing.T) {
	for _, n := range []int{64, 70} {
		cfg := testDefaults()
		cfg.Mode = config.ModeEnforce
		for i := range n {
			cfg.Allowlist.CIDRs = append(cfg.Allowlist.CIDRs, fmt.Sprintf("198.51.100.%d/32", 2*i))
		}
		buf := &syncBuf{}
		g, err := NewRolloutGate(&cfg, NewEngine(SettingsFromConfig(&cfg), quietLog()), GateOptions{}, slog.New(slog.NewTextHandler(buf, nil)))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = g.Close(t.Context()) }()
		store := decision.NewStore(decision.Options{})
		g.followStore(store)
		for _, network := range []string{"198.51.100.0/24", "203.0.113.0/24"} {
			if _, err := store.Add(t.Context(), decision.Decision{Scope: decision.ScopeCIDR, Value: network, Action: "block", Origin: decision.OriginFeed,
				Scenario: "test", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}
		store.Reexempt() // as with each reload
		lines := strings.Count(buf.String(), "allowlisted networks stay blocked")
		if want := map[int]int{64: 0, 70: 1}[n]; lines != want {
			t.Errorf("%d exceptions: %d warnings, want %d:\n%s", n, lines, want, buf.String())
		}
		if n == 70 && (!strings.Contains(buf.String(), "left_out=6") || !strings.Contains(buf.String(), "198.51.100.0/24")) {
			t.Errorf("the warning does not say how many, and where:\n%s", buf.String())
		}
	}
}

// Nothing is blocked at the bouncers in shadow mode, for what is in the shadow, or for
// what they leave to Bindii. An address that is allowed twice counts once.
func TestExceptionsAreReportedOnlyWhereBouncersBlock(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeShadow
	for i := range 70 {
		cfg.Allowlist.CIDRs = append(cfg.Allowlist.CIDRs, fmt.Sprintf("198.51.100.%d/32", 2*i), fmt.Sprintf("203.0.113.%d/32", 2*i))
	}
	buf := &syncBuf{}
	g, err := NewRolloutGate(&cfg, NewEngine(SettingsFromConfig(&cfg), quietLog()), GateOptions{}, slog.New(slog.NewTextHandler(buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = g.Close(t.Context()) }()
	g.dyn = map[netip.Addr]time.Time{}
	for i := range 70 {
		g.dyn[netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 2*i))] = time.Now().Add(time.Hour)
	}
	store := decision.NewStore(decision.Options{})
	g.followStore(store)
	add := func(network, action string, shadow bool) {
		t.Helper()
		if _, err := store.Add(t.Context(), decision.Decision{Scope: decision.ScopeCIDR, Value: network, Action: action, Origin: decision.OriginFeed,
			Scenario: "test", Shadow: shadow, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	warnings := func() int { return strings.Count(buf.String(), "allowlisted networks stay blocked") }
	add("198.51.100.0/24", "block", false)
	if n := warnings(); n != 0 {
		t.Errorf("%d warnings in shadow mode:\n%s", n, buf.String())
	}
	cfg.Mode = config.ModeEnforce
	g.Reload(&cfg)
	if n := warnings(); n != 1 || !strings.Contains(buf.String(), "left_out=6 ") {
		t.Errorf("%d warnings when it is enforced, want one with left_out=6:\n%s", n, buf.String())
	}
	add("203.0.113.0/24", "challenge", false)
	add("203.0.113.0/24", "block", true)
	if n := warnings(); n != 1 {
		t.Errorf("%d warnings, want none for a challenge or a shadow decision:\n%s", n, buf.String())
	}
	add("203.0.113.0/24", "block", false)
	if n := warnings(); n != 2 {
		t.Errorf("%d warnings, want one for each network:\n%s", n, buf.String())
	}
}
