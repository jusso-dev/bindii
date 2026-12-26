package decision

import (
	"net/netip"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// A decision for a client is for one fingerprint at one address, or at any
// address of one IPv6 host.
func TestClientScope(t *testing.T) {
	now := time.Now()
	add := func(s *Store, value string) (Decision, error) {
		return s.Add(t.Context(), Decision{Scope: ScopeClient, Value: value, Action: ActionTarpit, Origin: OriginScenario, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	}
	for value, want := range map[string]string{
		"203.0.113.9|k1":         "203.0.113.9|k1",
		" ::ffff:203.0.113.9|k1": "203.0.113.9|k1",
		"2001:470:7:7::1|k1":     "2001:470:7:7::/64|k1",
		"2001:470:7:7::/64|k1":   "2001:470:7:7::/64|k1",
		"fd00::1|k1":             "fd00::1|k1", // internal networks count by address
		"203.0.113.9|a|b":        "203.0.113.9|a|b",
		"203.0.113.9":            "",
		"203.0.113.9|":           "",
		"|k1":                    "",
		"203.0.113.0/24|k1":      "",
		"2001:470:7::/48|k1":     "",
		"fe80::1%en0|k1":         "",
		"203.0.113.9|k\n1":       "",
	} {
		s := NewStore(Options{})
		d, err := add(s, value)
		if want == "" {
			if err == nil {
				t.Errorf("%q accepted as %q", value, d.Value)
			}
			continue
		}
		if err != nil || d.Value != want {
			t.Errorf("%q: %q, %v, want %q", value, d.Value, err, want)
		}
	}

	s := NewStore(Options{})
	client := func(ip, key string, common bool) identity.Client {
		return identity.Client{IP: netip.MustParseAddr(ip), CorrelationKey: key, CommonKey: common}
	}
	v4, _ := add(s, "203.0.113.9|k1")
	if _, err := add(s, "2001:470:7:7::1|k1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ip, key string
		common  bool
		want    bool
	}{
		{"203.0.113.9", "k1", false, true},
		{"203.0.113.9", "k1", true, true}, // popular or not, it is this client
		{"203.0.113.9", "k2", false, false},
		{"203.0.113.10", "k1", false, false},
		{"2001:470:7:7::2", "k1", false, true},
		{"2001:470:7:8::1", "k1", false, false},
	} {
		if _, ok := s.LookupAt(client(c.ip, c.key, c.common), "", now); ok != c.want {
			t.Errorf("%s with %s (common %t): held %t, want %t", c.ip, c.key, c.common, ok, c.want)
		}
	}
	if _, err := s.Delete(t.Context(), v4.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.LookupAt(client("203.0.113.9", "k1", false), "", now); ok {
		t.Error("held after the decision was removed")
	}
	if _, ok := s.LookupAt(client("2001:470:7:7::9", "k1", false), "", now); !ok {
		t.Error("another decision went with it")
	}
}

// When one client's allowlist status changes, its decisions of scope client
// change like those of scope ip.
func TestReexemptAddrReachesClientDecisions(t *testing.T) {
	now, allowed := time.Now(), false
	s := NewStore(Options{})
	s.SetExempt(func(Decision) (bool, []string) { return allowed, nil })
	ids := map[Scope]int64{}
	for scope, v := range map[Scope]string{ScopeIP: "203.0.113.9", ScopeClient: "203.0.113.9|k1"} {
		d, err := s.Add(t.Context(), Decision{Scope: scope, Value: v, Action: ActionBlock, Origin: OriginScenario, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		ids[scope] = d.ID
	}
	for _, want := range []bool{true, false} {
		allowed = want
		s.ReexemptAddr(netip.MustParseAddr("203.0.113.9"))
		for scope, id := range ids {
			if d, _ := s.Get(id); d.Exempt != want {
				t.Errorf("scope %s: exempt %t after the client's allowlisting became %t", scope, d.Exempt, want)
			}
		}
		s.Reexempt() // bring both to the same state for the next round
	}
}
