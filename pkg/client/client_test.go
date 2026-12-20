package client_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/pkg/client"
)

type server struct {
	srv   *httptest.Server
	store *decision.Store
	key   string
	mu    sync.Mutex
	up    bool
}

func newServer(t *testing.T) *server {
	t.Helper()
	db, err := decision.OpenDB(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	keys, _ := decision.NewKeys(db.SQL(), 10)
	key, _ := keys.Add(context.Background(), "b", decision.PermRead)
	s := &server{store: decision.NewStore(decision.Options{}), key: key, up: true}
	mux := http.NewServeMux()
	decision.NewAPI(decision.APIOptions{Store: s.store, Keys: keys, Keepalive: 200 * time.Millisecond}).Register(mux)
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		up := s.up
		s.mu.Unlock()
		if !up {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *server) setUp(v bool) {
	s.mu.Lock()
	s.up = v
	s.mu.Unlock()
	if !v {
		s.srv.CloseClientConnections()
	}
}

func block(t *testing.T, s *decision.Store, scope decision.Scope, v string) decision.Decision {
	t.Helper()
	now := time.Now()
	d, err := s.Add(context.Background(), decision.Decision{Scope: scope, Value: v, Action: "block", Origin: "manual", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestClientSnapshotStreamReconnectAndCache(t *testing.T) {
	s := newServer(t)
	block(t, s.store, decision.ScopeIP, "203.0.113.1")
	cache := filepath.Join(t.TempDir(), "cache.json")
	m := client.NewMatcher()
	c, err := client.New(client.Options{URL: s.srv.URL, Key: s.key, Scopes: []string{"ip", "cidr"}, CacheFile: cache, Handler: m, Resync: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	ip := netip.MustParseAddr
	waitFor(t, func() bool { return m.Blocked(ip("203.0.113.1")) })
	d := block(t, s.store, decision.ScopeCIDR, "198.51.100.0/24")
	waitFor(t, func() bool { return m.Blocked(ip("198.51.100.77")) })
	if !c.Healthy() {
		t.Fatal("client should be healthy")
	}
	// Outage: last known decisions stay (fail open keeps blocks).
	s.setUp(false)
	time.Sleep(300 * time.Millisecond)
	if !m.Blocked(ip("203.0.113.1")) {
		t.Fatal("decisions lost during outage")
	}
	_, _ = s.store.Delete(context.Background(), d.ID)
	s.setUp(true)
	waitFor(t, func() bool { return !m.Blocked(ip("198.51.100.77")) })
	cancel()
	<-done

	// A new client resumes from the disk cache before reaching the API.
	m2 := client.NewMatcher()
	if _, err := client.New(client.Options{URL: "http://127.0.0.1:1", Key: s.key, CacheFile: cache, Handler: m2}); err != nil {
		t.Fatal(err)
	}
	if !m2.Blocked(ip("203.0.113.1")) || m2.Blocked(ip("198.51.100.77")) {
		t.Fatal("disk cache not restored")
	}
}

func TestMatcherIgnoresShadowAndOtherActions(t *testing.T) {
	m := client.NewMatcher()
	exp := time.Now().Add(time.Hour)
	m.Snapshot([]client.Decision{
		{ID: 1, Scope: "ip", Value: "192.0.2.1", Action: "block", Shadow: true, ExpiresAt: exp},
		{ID: 2, Scope: "ip", Value: "192.0.2.2", Action: "challenge", ExpiresAt: exp},
		{ID: 3, Scope: "session", Value: "x", Action: "block", ExpiresAt: exp},
		{ID: 4, Scope: "ip", Value: "192.0.2.4", Action: "block", ExpiresAt: time.Now().Add(-time.Second)},
	})
	for _, a := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.4"} {
		if m.Blocked(netip.MustParseAddr(a)) {
			t.Errorf("%s blocked", a)
		}
	}
}

func TestSubtract(t *testing.T) {
	p := netip.MustParsePrefix
	got := client.Subtract(p("203.0.113.0/24"), []netip.Prefix{p("203.0.113.5/32")})
	var total uint64
	for _, q := range got {
		if q.Contains(netip.MustParseAddr("203.0.113.5")) {
			t.Fatalf("exception still blocked: %v", got)
		}
		total += 1 << (32 - q.Bits())
	}
	if total != 255 || len(got) != 8 {
		t.Fatalf("subtract: %v (%d addresses)", got, total)
	}
	if client.Subtract(p("10.1.2.0/24"), []netip.Prefix{p("10.1.0.0/16")}) != nil {
		t.Fatal("a prefix inside an exception must vanish")
	}
	if g := client.Subtract(p("10.1.2.0/24"), []netip.Prefix{p("192.0.2.0/24"), p("2001:db8::/32")}); len(g) != 1 {
		t.Fatalf("unrelated exceptions: %v", g)
	}
	v6 := client.Subtract(p("2001:db8::/48"), []netip.Prefix{p("2001:db8::1/128")})
	if len(v6) != 80 {
		t.Fatalf("v6 subtract: %d parts", len(v6))
	}
}

func TestMatcherHonoursExceptAndBroadGuard(t *testing.T) {
	m := client.NewMatcher()
	exp := time.Now().Add(time.Hour)
	m.Snapshot([]client.Decision{
		{ID: 1, Scope: "cidr", Value: "203.0.113.0/24", Action: "block", Except: []string{"203.0.113.5/32"}, ExpiresAt: exp},
		{ID: 2, Scope: "cidr", Value: "10.0.0.0/8", Action: "block", ExpiresAt: exp},
	})
	if !m.Blocked(netip.MustParseAddr("203.0.113.6")) || m.Blocked(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("except not honoured")
	}
	if m.Blocked(netip.MustParseAddr("10.9.9.9")) {
		t.Fatal("broad cidr applied without opt-in")
	}
}
