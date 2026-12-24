package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/feeds"
	"github.com/jusso-dev/bindii/internal/identity"
)

// Tests of what is left of a feed after it changes, expires, is rolled back
// or loses its key.

type feedKey struct {
	priv ed25519.PrivateKey
	pub  feeds.PublicKey
}

func newFeedKey(t *testing.T) feedKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return feedKey{priv, feeds.PublicKey{ID: feeds.KeyID(pub), Key: pub}}
}

// drop puts a signed bundle in an offline source's incoming directory.
func (k feedKey) drop(t *testing.T, dir, feed, version string, validity time.Duration, files map[string][]byte) {
	t.Helper()
	now := time.Now()
	m := &feeds.Manifest{Feed: feed, Version: version, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(validity)}
	raw, err := feeds.Build(m, files, func(m *feeds.Manifest) error { return feeds.Sign(m, k.priv) })
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := feeds.Pack(&buf, raw, files); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, version+".bundle.tar.zst"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func lookupIP(s *decision.Store, ip string) (decision.Decision, bool) {
	return s.Lookup(identity.Client{IP: netip.MustParseAddr(ip)}, "")
}

func ipv4(lines string) map[string][]byte {
	return map[string][]byte{"indicators/ipv4.txt": []byte(lines)}
}

// While a version is staged, the one before it enforces, and must stop when
// its key is revoked.
func TestRevokedKeyWhileStaged(t *testing.T) {
	f, store := feedService(t)
	old, fresh := newFeedKey(t), newFeedKey(t)
	in := t.TempDir()
	src := feeds.Source{Name: "intel", Path: in, Trusted: []feeds.PublicKey{old.pub, fresh.pub}}
	set := feeds.Settings{Limits: feeds.DefaultLimits()}
	f.Updater = feeds.NewUpdater(t.TempDir(), set, []feeds.Source{src}, f, nil)
	old.drop(t, in, "intel", "1.0.0", 24*time.Hour, ipv4("203.0.113.7\n"))
	if err := f.Updater.Update(context.Background(), "intel", false); err != nil {
		t.Fatal(err)
	}
	set.Staged, set.StagingPeriod = true, time.Hour
	f.Updater.Apply(set, []feeds.Source{src})
	fresh.drop(t, in, "intel", "2.0.0", 24*time.Hour, ipv4("203.0.113.8\n"))
	if err := f.Updater.Update(context.Background(), "intel", false); err != nil {
		t.Fatal(err)
	}
	// The old key is compromised: revoke it by hot reload.
	set.Revoked = map[string]bool{old.pub.ID: true}
	f.Updater.Apply(set, []feeds.Source{src})
	f.Updater.Tick()
	f.Updater.Tick()
	if d, ok := lookupIP(store, "203.0.113.7"); ok && !d.Shadow {
		t.Fatalf("decision from content signed by the revoked key still enforced: %s %s shadow=%v expires in %s", d.Action, d.Value, d.Shadow, time.Until(d.ExpiresAt).Round(time.Hour))
	}
}

func TestDiskRollbackDropsScenarioDecisions(t *testing.T) {
	f, store := feedService(t)
	k := newFeedKey(t)
	in, root := t.TempDir(), t.TempDir()
	src := feeds.Source{Name: "intel", Path: in, Trusted: []feeds.PublicKey{k.pub}, Scenarios: true}
	set := feeds.Settings{Limits: feeds.DefaultLimits()}
	f.Updater = feeds.NewUpdater(root, set, []feeds.Source{src}, f, nil)
	for i, v := range []string{"1.0.0", "2.0.0"} {
		k.drop(t, in, "intel", v, 24*time.Hour, map[string][]byte{"scenarios/probe.yaml": []byte(fmt.Sprintf(feedScenario, i+1))})
		if err := f.Updater.Update(context.Background(), "intel", false); err != nil {
			t.Fatal(err)
		}
	}
	// The bad 2.0.0 scenario decided against an innocent client.
	now := time.Now()
	_, _ = store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.20", Action: "tarpit",
		Scenario: "community/probe", Reason: FeedReasonPrefix + "intel", Origin: decision.OriginFeed, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	// "bindii feeds rollback" without a reachable admin API works on disk.
	cli := feeds.NewUpdater(root, set, []feeds.Source{src}, nopSink{}, nil)
	if prev, err := cli.Rollback("intel", "operator"); err != nil || prev != "1.0.0" {
		t.Fatalf("setup: %q %v", prev, err)
	}
	f.Updater.Tick()
	if d, ok := lookupIP(store, "203.0.113.20"); ok {
		t.Fatalf("decision made by the rolled-back version's scenario survived: %s %s by %s", d.Action, d.Value, d.Scenario)
	}
}

func TestFeedDoesNotOutliveItsListing(t *testing.T) {
	f, store := feedService(t)
	now := time.Now()
	// A local scenario blocked the client for ten minutes.
	_, err := store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.7", Action: "block",
		Scenario: "bindii/local", Reason: "local", Origin: decision.OriginScenario, CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	// A feed lists the address by mistake, then withdraws it.
	exp := now.Add(30 * 24 * time.Hour)
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "1", ExpiresAt: exp, Indicators: []feeds.Indicator{ind(feeds.KindIPv4, "203.0.113.7/32", "")}})
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "2", ExpiresAt: exp, Reset: true})
	f.Deactivate("intel")
	if d, ok := lookupIP(store, "203.0.113.7"); ok && time.Until(d.ExpiresAt) > time.Hour {
		t.Fatalf("withdrawn feed indicator still blocks for %s (origin %s, scenario %s)", time.Until(d.ExpiresAt).Round(time.Hour), d.Origin, d.Scenario)
	}
}

func TestIndicatorListedByTwoFeeds(t *testing.T) {
	f, store := feedService(t)
	exp := time.Now().Add(24 * time.Hour)
	one := []feeds.Indicator{ind(feeds.KindIPv4, "203.0.113.7/32", "")}
	_ = f.Activate(feeds.Activation{Source: "a", Version: "1", ExpiresAt: exp, Indicators: one})
	_ = f.Activate(feeds.Activation{Source: "b", Version: "1", ExpiresAt: exp, Indicators: one})
	// Feed a drops the address; feed b still lists it.
	_ = f.Activate(feeds.Activation{Source: "a", Version: "2", ExpiresAt: exp})
	if _, ok := lookupIP(store, "203.0.113.7"); !ok {
		t.Fatal("feed b still lists 203.0.113.7 but nothing enforces it after feed a dropped it")
	}
}

func TestExpiredFeedKeepsEnforcing(t *testing.T) {
	f, store := feedService(t)
	k := newFeedKey(t)
	in := t.TempDir()
	src := feeds.Source{Name: "intel", Path: in, Trusted: []feeds.PublicKey{k.pub}}
	f.Updater = feeds.NewUpdater(t.TempDir(), feeds.Settings{Limits: feeds.DefaultLimits()}, []feeds.Source{src}, f, nil)
	k.drop(t, in, "intel", "1.0.0", 2*time.Second, ipv4("203.0.113.7\n"))
	if err := f.Updater.Update(context.Background(), "intel", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := lookupIP(store, "203.0.113.7"); !ok {
		t.Fatal("setup: not enforced before expiry")
	}
	time.Sleep(2200 * time.Millisecond)
	f.Updater.Tick() // the 10 second maintenance pass
	st := f.Updater.ActiveSources()["intel"]
	if _, ok := lookupIP(store, "203.0.113.7"); !ok {
		t.Fatalf("expired feed (phase %s, expired_grace 0) stopped enforcing at its expiry", st.Phase)
	}
}
