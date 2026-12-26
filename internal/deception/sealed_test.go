package deception

import (
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// Canaries are planted for someone to come back with, from elsewhere and days
// later. By then Bindii may have been restarted, or another replica may get the
// request. The value itself has to tell.
func TestCanariesOutliveTheRegistry(t *testing.T) {
	now := time.Date(2026, 12, 26, 15, 40, 0, 0, time.UTC)
	registry := func(secret string) *Registry {
		r := NewRegistryWithSecret(100, 7*24*time.Hour, []byte(secret))
		r.now = func() time.Time { return now }
		return r
	}
	here, attacker := registry("a secret"), scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.7"}
	c := here.Issue("/.env", attacker)

	now = now.Add(6*24*time.Hour + 23*time.Hour)
	restarted := registry("a secret")
	got, ok := restarted.Lookup(c.Value)
	if !ok || !got.Sealed || got.Value != c.Value {
		t.Fatalf("after a restart: %+v, %t", got, ok)
	}
	if d := c.IssuedAt.Sub(got.IssuedAt); d < 0 || d >= time.Hour {
		t.Errorf("issued at %s, taken for %s", c.IssuedAt, got.IssuedAt)
	}
	if !restarted.Own(got, []scoring.Key{{Kind: scoring.KeyCorrelation, Val: "k"}, attacker}) {
		t.Error("the client it was issued to is not known")
	}
	others := 0
	for i := range 200 {
		if restarted.Own(got, []scoring.Key{{Kind: scoring.KeyIP, Val: "198.51.100." + string(rune('a'+i))}}) {
			others++
		}
	}
	if others > 3 {
		t.Errorf("%d of 200 others pass for the client", others)
	}
	if _, ok := registry("another secret").Lookup(c.Value); ok {
		t.Error("a canary of another deployment is recognised")
	}
	b := []byte(c.Value)
	for i := tagLen; i < len(b); i++ {
		old := b[i]
		if b[i]++; !isB32(string(b[i : i+1])) {
			b[i] = 'A' + (old-'A'+1)%2
		}
		if _, ok := restarted.Lookup(string(b)); ok {
			t.Errorf("recognised with another letter at %d", i)
		}
		b[i] = old
	}
	now = now.Add(2 * time.Hour)
	if _, ok := restarted.Lookup(c.Value); ok {
		t.Error("recognised after its time")
	}
	now = c.IssuedAt.Add(-30 * time.Minute) // the clock of another replica is behind
	if _, ok := registry("a secret").Lookup(c.Value); !ok {
		t.Error("not recognised by a replica whose clock is behind")
	}
}

// The values must not give away that they belong together, or what is in them.
func TestCanariesShowNothing(t *testing.T) {
	r := NewRegistryWithSecret(10000, time.Hour, []byte("a secret"))
	k := scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.7"}
	seen := map[string]bool{}
	var letters [canaryLen]map[byte]int
	const n = 2000
	for range n {
		v := r.Issue("/.env", k).Value // far more than one client ever gets
		if len(v) != tagLen+canaryLen || !isB32(v) {
			t.Fatalf("value %q", v)
		}
		seen[v] = true
		for i := range letters {
			if letters[i] == nil {
				letters[i] = map[byte]int{}
			}
			letters[i][v[tagLen+i]]++
		}
	}
	if len(seen) < n-n/100 {
		t.Errorf("%d different values of %d", len(seen), n)
	}
	for i, m := range letters { // each of 32 letters is to be expected 62 times
		for l, c := range m {
			if len(m) != 32 || c > 125 {
				t.Errorf("position %d: %d different letters, %c %d times of %d", i, len(m), l, c, n)
				break
			}
		}
	}
}

// Whether a canary is still recognised at the end of its time must not depend
// on whether someone has asked before, or on a restart.
func TestCanaryLastsAsLongAsConfigured(t *testing.T) {
	start := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	for _, ttl := range []time.Duration{time.Hour, 90 * time.Minute, 168 * time.Hour} {
		for minute := range 60 {
			now := start.Add(time.Duration(minute) * time.Minute)
			registry := func() *Registry {
				r := NewRegistryWithSecret(100, ttl, []byte("a secret"))
				r.now = func() time.Time { return now }
				return r
			}
			r := registry()
			issued := now
			c := r.Issue("/.env", scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.7"})
			for _, after := range []time.Duration{ttl - time.Second, ttl, ttl + time.Second, ttl + 30*time.Minute, ttl + 2*time.Hour} {
				now = issued.Add(after)
				_, first := r.Lookup(c.Value)
				_, second := r.Lookup(c.Value)
				_, restarted := registry().Lookup(c.Value)
				if first != second || first != restarted || after <= ttl && !first || after >= ttl+2*time.Hour && first {
					t.Fatalf("issued at %s for %s, %s later: %t, %t, after a restart %t", issued.Format("15:04"), ttl, after, first, second, restarted)
				}
			}
		}
	}
}

// Made-up canaries take time to check, and a thousand fit into a request. One
// that is known is found behind any number of them.
func TestMadeUpCanariesAreNotAllChecked(t *testing.T) {
	r := NewRegistryWithSecret(100, time.Hour, []byte("a secret"))
	s := &Service{Canaries: r}
	s.matcher.Store(NewMatcher(nil))
	real := r.Issue("/.env", scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.7"})
	other := NewRegistryWithSecret(100, time.Hour, []byte("a secret")).Issue("/.env", scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.7"})
	madeUp := func(n int) (parts []string) {
		for i := range n {
			parts = append(parts, r.tag+strings.Repeat("A", canaryLen-2)+string(rune('A'+i/26%26))+string(rune('A'+i%26)))
		}
		return parts
	}
	find := func(parts []string) bool {
		_, ok := s.CheckCanaries(func(Canary) bool { return false }, parts...)
		return ok
	}
	if !find(append(madeUp(600), real.Value)) {
		t.Error("a known canary hides behind made-up ones")
	}
	if !find(append(madeUp(maxSeals-1), other.Value)) || find(append(madeUp(maxSeals), other.Value)) {
		t.Errorf("not %d values are checked", maxSeals)
	}
}
