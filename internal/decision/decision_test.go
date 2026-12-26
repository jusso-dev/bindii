package decision

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)} }

func dec(scope Scope, v, action, origin string, ttl time.Duration, now time.Time) Decision {
	return Decision{Scope: scope, Value: v, Action: action, Origin: origin, CreatedAt: now, ExpiresAt: now.Add(ttl)}
}

func TestNormalise(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		d    Decision
		want string
		ok   bool
	}{
		{dec(ScopeIP, "::ffff:192.0.2.1", "block", "manual", time.Hour, now), "192.0.2.1", true},
		{dec(ScopeCIDR, "192.0.2.77/24", "block", "manual", time.Hour, now), "192.0.2.0/24", true},
		{dec(ScopeASN, "AS64500", "block", "manual", time.Hour, now), "64500", true},
		{dec(ScopeIP, "nope", "block", "manual", time.Hour, now), "", false},
		{dec(ScopeIP, "192.0.2.1", "nuke", "manual", time.Hour, now), "", false},
		{dec(ScopeIP, "192.0.2.1", "block", "who", time.Hour, now), "", false},
		{dec(ScopeSession, "a\nb", "block", "manual", time.Hour, now), "", false},
		{dec(ScopeIP, "192.0.2.1", "block", "manual", -time.Hour, now), "", false},
	} {
		d := tc.d
		err := Normalise(&d)
		if (err == nil) != tc.ok || (tc.ok && d.Value != tc.want) {
			t.Errorf("%+v: %v %q", tc.d, err, d.Value)
		}
	}
	d := dec(ScopeIP, "192.0.2.1", "block", "scenario", time.Hour, now)
	d.EnforceInShadow = true
	if Normalise(&d) == nil {
		t.Fatal("enforce_in_shadow on an automatic decision accepted")
	}
}

func TestPriorityLookup(t *testing.T) {
	c := newClock()
	s := NewStore(Options{Now: c.now})
	ctx := context.Background()
	now := c.now()
	mustAdd := func(d Decision) Decision {
		t.Helper()
		out, err := s.Add(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	mustAdd(dec(ScopeIP, "203.0.113.5", "challenge", "scoring", time.Hour, now))
	mustAdd(dec(ScopeCIDR, "203.0.113.0/24", "tarpit", "feed", time.Hour, now))
	cl := identity.Client{IP: netip.MustParseAddr("203.0.113.5"), CorrelationKey: "k", JA4: "t13d", ASN: 64500}
	if d, ok := s.Lookup(cl, ""); !ok || d.Action != "tarpit" {
		t.Fatalf("tarpit via cidr should outrank challenge: %+v", d)
	}
	mustAdd(dec(ScopeJA4, "t13d", "block", "scenario", time.Hour, now))
	if d, _ := s.Lookup(cl, ""); d.Action != "block" || d.Scope != ScopeJA4 {
		t.Fatalf("block via ja4: %+v", d)
	}
	// A manual log decision never hides an automatic block.
	mustAdd(dec(ScopeASN, "64500", "log", "manual", time.Hour, now))
	if d, _ := s.Lookup(cl, ""); d.Action != "block" {
		t.Fatalf("manual log hid a block: %+v", d)
	}
	// A manual enforcing decision outranks automatic ones.
	m := mustAdd(dec(ScopeASN, "64500", "challenge", "manual", time.Hour, now))
	if d, _ := s.Lookup(cl, ""); d.ID != m.ID {
		t.Fatalf("manual decision must win: %+v", d)
	}
	// Without challenge decisions (a solved challenge) the block applies.
	if d, _ := s.LookupWithout(cl, "", now, "challenge"); d.Action != "block" {
		t.Fatalf("lookup without challenge: %+v", d)
	}
	// Shadow decisions never outrank enforcing ones.
	sh := dec(ScopeSession, "sess", "block", "scenario", time.Hour, now)
	sh.Shadow = true
	mustAdd(sh)
	if d, _ := s.Lookup(cl, "sess"); d.Shadow {
		t.Fatalf("shadow decision outranked: %+v", d)
	}
	// Common correlation keys are not used.
	mustAdd(dec(ScopeCorrelation, "k", "block", "decoy", time.Hour, now))
	cl2 := identity.Client{IP: netip.MustParseAddr("198.51.100.1"), CorrelationKey: "k", CommonKey: true}
	if _, ok := s.Lookup(cl2, ""); ok {
		t.Fatal("common correlation key matched")
	}
	// IPv6 CIDR.
	mustAdd(dec(ScopeCIDR, "2001:db8::/48", "block", "feed", time.Hour, now))
	if _, ok := s.Lookup(identity.Client{IP: netip.MustParseAddr("2001:db8::9")}, ""); !ok {
		t.Fatal("v6 cidr")
	}
}

func TestDedupAndExpiry(t *testing.T) {
	c := newClock()
	s := NewStore(Options{Now: c.now})
	ctx := context.Background()
	a, _ := s.Add(ctx, dec(ScopeIP, "192.0.2.1", "block", "scenario", time.Hour, c.now()))
	b, _ := s.Add(ctx, dec(ScopeIP, "192.0.2.1", "block", "scenario", 3*time.Hour, c.now()))
	if a.ID != b.ID || s.Len() != 1 || !b.ExpiresAt.Equal(c.now().Add(3*time.Hour)) {
		t.Fatalf("dedup: %+v %+v len %d", a, b, s.Len())
	}
	// Shorter expiry does not shrink it.
	x, _ := s.Add(ctx, dec(ScopeIP, "192.0.2.1", "block", "scenario", time.Minute, c.now()))
	if !x.ExpiresAt.Equal(b.ExpiresAt) {
		t.Fatal("expiry shortened")
	}
	// Shadow then enforcing upgrades; enforcing is never downgraded.
	sh := dec(ScopeIP, "192.0.2.2", "tarpit", "decoy", time.Hour, c.now())
	sh.Shadow = true
	s1, _ := s.Add(ctx, sh)
	up, _ := s.Add(ctx, dec(ScopeIP, "192.0.2.2", "tarpit", "decoy", time.Hour, c.now()))
	if up.ID != s1.ID || up.Shadow {
		t.Fatalf("upgrade: %+v", up)
	}
	down, _ := s.Add(ctx, sh)
	if down.Shadow {
		t.Fatal("downgraded to shadow")
	}
	cur := s.Cursor()
	c.add(4 * time.Hour)
	if n := s.Sweep(); n != 2 || s.Len() != 0 {
		t.Fatalf("sweep removed %d, len %d", n, s.Len())
	}
	d, err := s.Changes(cur, Filter{IncludeShadow: true}, 0)
	if err != nil || len(d.Deleted) != 2 {
		t.Fatalf("delete deltas: %+v %v", d, err)
	}
}

func TestNormaliseRejectsDangerousPrefixes(t *testing.T) {
	now := time.Now()
	for _, v := range []string{"::ffff:0:0/96", "::ffff:0:0/90", "0.0.0.0/0", "10.0.0.0/4"} {
		d := dec(ScopeCIDR, v, "block", "manual", time.Hour, now)
		if err := Normalise(&d); err == nil {
			t.Errorf("%s accepted as %s", v, d.Value)
		}
	}
	d := dec(ScopeCIDR, "10.0.0.0/8", "block", "scenario", time.Hour, now)
	if Normalise(&d) == nil {
		t.Fatal("automatic /8 accepted")
	}
	d = dec(ScopeCIDR, "10.0.0.0/8", "block", "manual", time.Hour, now)
	if Normalise(&d) != nil {
		t.Fatal("manual /8 rejected")
	}
	// The store never panics on a CIDR it accepted.
	s := NewStore(Options{})
	if _, err := s.Add(context.Background(), dec(ScopeCIDR, "::ffff:0:0/96", "block", "manual", time.Hour, now)); err == nil {
		t.Fatal("mapped /96 accepted by the store")
	}
}

func TestManualTakesOverAutomatic(t *testing.T) {
	s := NewStore(Options{})
	now := time.Now()
	a, _ := s.Add(context.Background(), dec(ScopeIP, "192.0.2.1", "block", "scenario", time.Hour, now))
	m, _ := s.Add(context.Background(), dec(ScopeIP, "192.0.2.1", "block", "manual", time.Hour, now))
	if m.ID != a.ID || m.Origin != OriginManual {
		t.Fatalf("takeover: %+v", m)
	}
	s.SetEnforcement(false, true)
	if snap, _ := s.Snapshot(Filter{}); len(snap) != 1 {
		t.Fatal("taken-over decision hidden during forced shadow")
	}
}

func TestRingWrapsWithoutCopying(t *testing.T) {
	s := NewStore(Options{})
	now := time.Now()
	ctx := context.Background()
	first := s.Cursor()
	for i := 0; i < ringSize+500; i++ {
		_, _ = s.Add(ctx, dec(ScopeIP, netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(), "block", "feed", time.Hour, now))
	}
	if _, err := s.Changes(first, Filter{}, 0); !errors.Is(err, ErrCursorExpired) {
		t.Fatal("overwritten history must ask for a resync")
	}
	cur := s.Cursor()
	d, err := s.Changes(cur-10, Filter{}, 0)
	if err != nil || len(d.New) != 10 || d.Cursor != cur {
		t.Fatalf("recent history: %d %v", len(d.New), err)
	}
	// Writes after the ring is full stay cheap.
	start := time.Now()
	for i := 0; i < 2000; i++ {
		_, _ = s.Add(ctx, dec(ScopeIP, netip.AddrFrom4([4]byte{11, 0, byte(i >> 8), byte(i)}).String(), "block", "feed", time.Hour, now))
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("2000 writes after the ring filled took %s", el)
	}
}

func TestLoadAboveCapKeepsManual(t *testing.T) {
	now := time.Now()
	var initial []Decision
	for i := 1; i <= 5; i++ {
		d := dec(ScopeIP, fmt.Sprintf("192.0.2.%d", i), "block", "feed", time.Hour, now)
		d.ID = int64(i)
		initial = append(initial, d)
	}
	m := dec(ScopeIP, "192.0.2.99", "block", "manual", time.Hour, now)
	m.ID = 6
	initial = append(initial, m)
	rp := &recPersist{}
	s := NewStore(Options{MaxDecisions: 3, Initial: initial, Persister: rp})
	if _, ok := s.Get(6); !ok || s.Len() != 3 {
		t.Fatalf("manual decision dropped on load (len %d)", s.Len())
	}
	if len(rp.removed) != 3 {
		t.Fatalf("dropped rows not deleted from persistence: %v", rp.removed)
	}
}

type recPersist struct{ removed []int64 }

func (r *recPersist) Upsert(Decision)   {}
func (r *recPersist) Remove(d Decision) { r.removed = append(r.removed, d.ID) }

func TestReexempt(t *testing.T) {
	s := NewStore(Options{})
	now := time.Now()
	a, _ := s.Add(context.Background(), dec(ScopeIP, "192.0.2.9", "block", "scenario", time.Hour, now))
	cur := s.Cursor()
	s.SetExempt(func(d Decision) (bool, []string) { return d.Value == "192.0.2.9", nil })
	if n := s.Reexempt(); n != 1 {
		t.Fatalf("reexempt %d", n)
	}
	d, _ := s.Changes(cur, Filter{}, 0)
	if len(d.Deleted) != 1 || d.Deleted[0].ID != a.ID {
		t.Fatalf("bouncers not told: %+v", d)
	}
	// Removing the host from the allowlist restores the decision.
	cur = s.Cursor()
	s.SetExempt(func(Decision) (bool, []string) { return false, nil })
	if n := s.Reexempt(); n != 1 {
		t.Fatalf("un-exempt %d", n)
	}
	d, _ = s.Changes(cur, Filter{}, 0)
	if len(d.New) != 1 || d.New[0].ID != a.ID {
		t.Fatalf("bouncers not given the decision back: %+v", d)
	}
}

func TestCapEvictsFeedFirst(t *testing.T) {
	c := newClock()
	s := NewStore(Options{Now: c.now, MaxDecisions: 3})
	ctx := context.Background()
	now := c.now()
	_, _ = s.Add(ctx, dec(ScopeIP, "192.0.2.1", "block", "manual", time.Hour, now))
	_, _ = s.Add(ctx, dec(ScopeIP, "192.0.2.2", "block", "feed", 2*time.Hour, now))
	_, _ = s.Add(ctx, dec(ScopeIP, "192.0.2.3", "block", "feed", time.Hour, now))
	if _, err := s.Add(ctx, dec(ScopeIP, "192.0.2.4", "block", "scenario", time.Hour, now)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup(identity.Client{IP: netip.MustParseAddr("192.0.2.3")}, ""); ok {
		t.Fatal("the feed decision with the shortest expiry should have been evicted")
	}
	if _, ok := s.Lookup(identity.Client{IP: netip.MustParseAddr("192.0.2.1")}, ""); !ok {
		t.Fatal("manual decision evicted")
	}
	// A feed decision cannot evict scenario or manual ones.
	_, _ = s.Add(ctx, dec(ScopeIP, "192.0.2.5", "block", "feed", time.Hour, now)) // evicts the last feed one
	_, _ = s.Add(ctx, dec(ScopeIP, "192.0.2.6", "block", "manual", time.Hour, now))
	if _, err := s.Add(ctx, dec(ScopeIP, "192.0.2.7", "block", "feed", time.Hour, now)); !errors.Is(err, ErrFull) {
		t.Fatalf("feed decision evicted a stronger tier: %v", err)
	}
	if s.Evicted() == 0 {
		t.Fatal("evictions not counted")
	}
}

func TestEnforcementVisibility(t *testing.T) {
	c := newClock()
	s := NewStore(Options{Now: c.now})
	ctx := context.Background()
	auto, _ := s.Add(ctx, dec(ScopeIP, "192.0.2.1", "block", "scenario", time.Hour, c.now()))
	man, _ := s.Add(ctx, dec(ScopeIP, "192.0.2.2", "block", "manual", time.Hour, c.now()))
	eis := dec(ScopeIP, "192.0.2.3", "block", "manual", time.Hour, c.now())
	eis.EnforceInShadow = true
	e, _ := s.Add(ctx, eis)
	ids := func() map[int64]bool {
		l, _ := s.Snapshot(Filter{})
		m := map[int64]bool{}
		for _, d := range l {
			m[d.ID] = true
		}
		return m
	}
	if v := ids(); !v[auto.ID] || !v[man.ID] || !v[e.ID] {
		t.Fatalf("enforce: %v", v)
	}
	cur := s.Cursor()
	s.SetEnforcement(false, true) // forced shadow
	if v := ids(); v[auto.ID] || !v[man.ID] || !v[e.ID] {
		t.Fatalf("forced shadow keeps manual only: %v", v)
	}
	d, _ := s.Changes(cur, Filter{}, 0)
	if len(d.Deleted) != 1 || d.Deleted[0].ID != auto.ID {
		t.Fatalf("forced shadow delta: %+v", d)
	}
	s.SetEnforcement(true, false) // shadow mode
	if v := ids(); v[auto.ID] || v[man.ID] || !v[e.ID] {
		t.Fatalf("shadow keeps enforce_in_shadow only: %v", v)
	}
	cur = s.Cursor()
	s.SetEnforcement(false, false)
	d, _ = s.Changes(cur, Filter{}, 0)
	if len(d.New) != 2 {
		t.Fatalf("resume must re-publish: %+v", d)
	}
}

func TestExemptMakesAutoShadow(t *testing.T) {
	s := NewStore(Options{})
	s.SetExempt(func(d Decision) (bool, []string) { return d.Value == "192.0.2.9", nil })
	now := time.Now()
	a, _ := s.Add(context.Background(), dec(ScopeIP, "192.0.2.9", "block", "scenario", time.Hour, now))
	m, _ := s.Add(context.Background(), dec(ScopeIP, "192.0.2.9", "tarpit", "manual", time.Hour, now))
	eis := dec(ScopeIP, "192.0.2.9", "challenge", "manual", time.Hour, now)
	eis.EnforceInShadow = true
	e, _ := s.Add(context.Background(), eis)
	if !a.Exempt || !m.Exempt || e.Exempt || a.Shadow {
		t.Fatalf("allowlist must exempt everything but enforce_in_shadow, without making it shadow: %+v %+v %+v", a, m, e)
	}
	if snap, _ := s.Snapshot(Filter{}); len(snap) != 1 || snap[0].ID != e.ID {
		t.Fatalf("bouncers must only see the enforce_in_shadow decision: %+v", snap)
	}
}

func TestPersistenceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(Options{Persister: db})
	ctx := context.Background()
	now := time.Now()
	a, _ := s.Add(ctx, dec(ScopeIP, "192.0.2.1", "block", "manual", time.Hour, now))
	b, _ := s.Add(ctx, dec(ScopeCIDR, "198.51.100.0/24", "tarpit", "feed", time.Hour, now))
	_, _ = s.Delete(ctx, b.ID)
	cur := s.Cursor()
	if err := db.Close(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, DBFile))
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("db mode %v", st.Mode().Perm())
	}
	db2, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db2.Close(ctx) }()
	decs, next, err := db2.Load(time.Now())
	if err != nil || len(decs) != 1 || decs[0].ID != a.ID || next <= b.ID {
		t.Fatalf("load: %+v next %d %v", decs, next, err)
	}
	b1, _ := db2.NextBoot()
	b2, _ := db2.NextBoot()
	if b2 != b1+1 {
		t.Fatalf("boot counter %d %d", b1, b2)
	}
	s2 := NewStore(Options{Persister: db2, Initial: decs, NextID: next, Boot: b2})
	c, _ := s2.Add(ctx, dec(ScopeIP, "192.0.2.2", "block", "manual", time.Hour, now))
	if c.ID <= b.ID {
		t.Fatal("IDs reused after restart")
	}
	// Every cursor from an earlier boot, even one ahead of what the old
	// process persisted, is older than this boot's history: resync.
	if _, err := s2.Changes(cur, Filter{}, 0); !errors.Is(err, ErrCursorExpired) {
		t.Fatalf("old cursor: %v", err)
	}
	if s2.Cursor() <= cur+1000 {
		t.Fatalf("boot cursor %d not above the previous boot's %d", s2.Cursor(), cur)
	}
}

// --- API ---

type apiFixture struct {
	srv   *httptest.Server
	store *Store
	read  string
	write string
	db    *DB
}

func newAPI(t *testing.T) *apiFixture {
	t.Helper()
	db, err := OpenDB(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	keys, err := NewKeys(db.SQL(), 10)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := keys.Add(context.Background(), "fw", PermRead)
	if err != nil {
		t.Fatal(err)
	}
	wk, _ := keys.Add(context.Background(), "admin", PermWrite)
	store := NewStore(Options{Persister: db})
	mux := http.NewServeMux()
	NewAPI(APIOptions{Store: store, Keys: keys, DB: db, Keepalive: time.Second}).Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &apiFixture{srv: srv, store: store, read: rk, write: wk, db: db}
}

func (f *apiFixture) do(t *testing.T, method, path, key, body string) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, f.srv.URL+path, rd)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(b)
}

func TestAPIAuthAndPermissions(t *testing.T) {
	f := newAPI(t)
	if r, _ := f.do(t, "GET", "/v1/decisions", "", ""); r.StatusCode != 401 {
		t.Fatalf("no key: %d", r.StatusCode)
	}
	if r, _ := f.do(t, "GET", "/v1/decisions", f.read, ""); r.StatusCode != 200 {
		t.Fatalf("read key: %d", r.StatusCode)
	}
	body := `{"scope":"ip","value":"203.0.113.9","action":"block","duration":"1h","reason":"test"}`
	if r, _ := f.do(t, "POST", "/v1/decisions", f.read, body); r.StatusCode != 403 {
		t.Fatalf("read key wrote: %d", r.StatusCode)
	}
	r, b := f.do(t, "POST", "/v1/decisions", f.write, body)
	if r.StatusCode != 201 {
		t.Fatalf("write key: %d %s", r.StatusCode, b)
	}
	var d Decision
	_ = json.Unmarshal([]byte(b), &d)
	if d.Origin != OriginManual || d.ID == 0 {
		t.Fatalf("added: %+v", d)
	}
	if r, _ := f.do(t, "POST", "/v1/decisions", f.write, `{"scope":"ip","value":"x","action":"block","duration":"1h"}`); r.StatusCode != 400 {
		t.Fatal("invalid value accepted")
	}
	if r, _ := f.do(t, "POST", "/v1/decisions", f.write, `{"scope":"ip","value":"203.0.113.1","action":"block","duration":"1h","origin":"feed"}`); r.StatusCode != 400 {
		t.Fatal("unknown field accepted")
	}
	if r, _ := f.do(t, "DELETE", fmt.Sprintf("/v1/decisions/%d", d.ID), f.write, ""); r.StatusCode != 204 {
		t.Fatalf("delete: %d", r.StatusCode)
	}
	log, _ := AuditLog(context.Background(), f.db.SQL(), 10)
	if len(log) != 2 || log[0].Op != "decision.delete" || log[1].Actor != "admin" {
		t.Fatalf("audit: %+v", log)
	}
	// Token exchange.
	r, b = f.do(t, "POST", "/v1/auth/token", f.read, "")
	var tok struct{ Token string }
	_ = json.Unmarshal([]byte(b), &tok)
	if r.StatusCode != 200 || !strings.HasPrefix(tok.Token, "bdt_") {
		t.Fatalf("token: %d %s", r.StatusCode, b)
	}
	if r, _ := f.do(t, "GET", "/v1/heartbeat", tok.Token, ""); r.StatusCode != 200 {
		t.Fatalf("token auth: %d", r.StatusCode)
	}
}

func TestAPILockout(t *testing.T) {
	f := newAPI(t)
	for i := 0; i < maxAuthFailures; i++ {
		f.do(t, "GET", "/v1/decisions", "bdk_wrong", "")
	}
	if r, _ := f.do(t, "GET", "/v1/decisions", "bdk_wrong", ""); r.StatusCode != 429 {
		t.Fatalf("lockout not enforced: %d", r.StatusCode)
	}
	// A valid key still works from the locked address.
	if r, _ := f.do(t, "GET", "/v1/decisions", f.read, ""); r.StatusCode != 200 {
		t.Fatalf("valid key locked out: %d", r.StatusCode)
	}
}

func readEvents(t *testing.T, sc *bufio.Scanner, n int) []Delta {
	t.Helper()
	var out []Delta
	var data string
	for len(out) < n && sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "data: "):
			data = line[6:]
		case line == "" && data != "":
			var d Delta
			_ = json.Unmarshal([]byte(data), &d)
			out = append(out, d)
			data = ""
		}
	}
	return out
}

func TestSSEStreamAndLastEventID(t *testing.T) {
	f := newAPI(t)
	ctx := context.Background()
	now := time.Now()
	first, _ := f.store.Add(ctx, dec(ScopeIP, "192.0.2.1", "block", "scenario", time.Hour, now))
	req, _ := http.NewRequest("GET", f.srv.URL+"/v1/decisions/stream?startup=true&scopes=ip,cidr", nil)
	req.Header.Set("Authorization", "Bearer "+f.read)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(resp.Body)
	snap := readEvents(t, sc, 1)
	if len(snap) != 1 || len(snap[0].New) != 1 || snap[0].New[0].ID != first.ID {
		t.Fatalf("snapshot: %+v", snap)
	}
	_, _ = f.store.Add(ctx, dec(ScopeSession, "s1", "block", "scenario", time.Hour, now)) // filtered out
	second, _ := f.store.Add(ctx, dec(ScopeIP, "192.0.2.2", "block", "scenario", time.Hour, now))
	ev := readEvents(t, sc, 1)
	if len(ev) != 1 || len(ev[0].New) != 1 || ev[0].New[0].ID != second.ID {
		t.Fatalf("delta: %+v", ev)
	}
	last := ev[0].Cursor
	_ = resp.Body.Close()

	// Changes while disconnected are replayed after Last-Event-ID.
	_, _ = f.store.Delete(ctx, first.ID)
	req, _ = http.NewRequest("GET", f.srv.URL+"/v1/decisions/stream", nil)
	req.Header.Set("Authorization", "Bearer "+f.read)
	req.Header.Set("Last-Event-ID", fmt.Sprint(last))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	ev = readEvents(t, bufio.NewScanner(resp.Body), 2) // a cursor event, then the delta
	if len(ev) != 2 || ev[0].Cursor != last || len(ev[1].Deleted) != 1 || ev[1].Deleted[0].ID != first.ID {
		t.Fatalf("resume: %+v", ev)
	}
	// A cursor from the future (a restarted server) asks for a resync.
	req, _ = http.NewRequest("GET", f.srv.URL+"/v1/decisions/stream", nil)
	req.Header.Set("Authorization", "Bearer "+f.read)
	req.Header.Set("Last-Event-ID", "999999")
	r2, _ := http.DefaultClient.Do(req)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusGone {
		t.Fatalf("future cursor: %d", r2.StatusCode)
	}
}

func TestKeysRevocationAppliesToTokens(t *testing.T) {
	f := newAPI(t)
	_, b := f.do(t, "POST", "/v1/auth/token", f.read, "")
	var tok struct{ Token string }
	_ = json.Unmarshal([]byte(b), &tok)
	keys, _ := NewKeys(f.db.SQL(), 10)
	if err := keys.Delete(context.Background(), "fw"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if r, _ := f.do(t, "GET", "/v1/heartbeat", f.read, ""); r.StatusCode != 401 {
		t.Fatalf("revoked key still works: %d", r.StatusCode)
	}
	if r, _ := f.do(t, "GET", "/v1/heartbeat", tok.Token, ""); r.StatusCode != 401 {
		t.Fatalf("token of a revoked key still works: %d", r.StatusCode)
	}
	// Re-adding the name issues a new key; old tokens stay dead.
	if _, err := keys.Add(context.Background(), "fw", PermRead); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if r, _ := f.do(t, "GET", "/v1/heartbeat", tok.Token, ""); r.StatusCode != 401 {
		t.Fatalf("old token revived by re-adding the name: %d", r.StatusCode)
	}
}

func BenchmarkLookup100k(b *testing.B) {
	s := NewStore(Options{})
	now := time.Now()
	ctx := context.Background()
	for i := 0; i < 100000; i++ {
		_, _ = s.Add(ctx, dec(ScopeIP, netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(), "block", "feed", time.Hour, now))
	}
	for i := 0; i < 200; i++ {
		_, _ = s.Add(ctx, dec(ScopeCIDR, fmt.Sprintf("172.%d.0.0/16", i%32), "block", "feed", time.Hour, now))
	}
	cl := identity.Client{IP: netip.MustParseAddr("203.0.113.7"), CorrelationKey: "k", JA4: "t13d", ASN: 64500}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Lookup(cl, "sess")
	}
}

func TestRecentlyRemoved(t *testing.T) {
	now := time.Now()
	s := NewStore(Options{Now: func() time.Time { return now }})
	a, _ := s.Add(context.Background(), Decision{Scope: ScopeIP, Value: "203.0.113.1", Action: "block", Origin: OriginManual, ExpiresAt: now.Add(time.Minute)})
	b, _ := s.Add(context.Background(), Decision{Scope: ScopeIP, Value: "203.0.113.2", Action: "block", Origin: OriginManual, ExpiresAt: now.Add(time.Hour)})
	_, _ = s.Delete(context.Background(), b.ID)
	now = now.Add(2 * time.Minute)
	s.Sweep()
	got := s.RecentlyRemoved(Filter{}, 10)
	if len(got) != 2 || got[0].ID != a.ID || got[0].Cause != "expired" || got[1].Cause != "deleted" {
		t.Fatalf("removed: %+v", got)
	}
	for i := 0; i < removedKeep+5; i++ {
		d, _ := s.Add(context.Background(), Decision{Scope: ScopeIP, Value: fmt.Sprintf("198.51.%d.%d", i/250, i%250+1), Action: "log", Origin: OriginManual, ExpiresAt: now.Add(time.Hour)})
		_, _ = s.Delete(context.Background(), d.ID)
	}
	got = s.RecentlyRemoved(Filter{}, 0)
	if len(got) != removedKeep || got[0].Value != fmt.Sprintf("198.51.%d.%d", (removedKeep+4)/250, (removedKeep+4)%250+1) {
		t.Fatalf("ring: %d, first %s", len(got), got[0].Value)
	}
}

// An always-enforced decision is returned beside a stronger plain one,
// which shadow mode or an allowlist may waive.
func TestMatchReturnsOutrankedAlwaysDecision(t *testing.T) {
	now := time.Now()
	s := NewStore(Options{})
	add := func(scope Scope, value, action string, always bool) {
		t.Helper()
		d := dec(scope, value, action, OriginManual, time.Hour, now)
		d.EnforceInShadow = always
		if _, err := s.Add(context.Background(), d); err != nil {
			t.Fatal(err)
		}
	}
	add(ScopeIP, "203.0.113.7", "tarpit", true)
	cl := identity.Client{IP: netip.MustParseAddr("203.0.113.7")}
	if best, always, ok := s.Match(cl, "", now, Skip{}); !ok || !best.EnforceInShadow || always != nil {
		t.Fatalf("alone: %+v %+v", best, always)
	}
	add(ScopeCIDR, "203.0.113.0/24", "block", false)
	if best, always, _ := s.Match(cl, "", now, Skip{}); best.Action != "block" || always == nil || always.Action != "tarpit" {
		t.Fatalf("outranked: %+v %+v", best, always)
	}
	add(ScopeCIDR, "203.0.112.0/23", "block", true)
	if best, always, _ := s.Match(cl, "", now, Skip{}); best.Action != "block" || !best.EnforceInShadow || always != nil {
		t.Fatalf("equal strength: %+v %+v", best, always)
	}
}

// A disk that is full when Bindii starts keeps nothing from being read. What is
// decided meanwhile is saved once there is space, whether or not more follows.
func TestStartWithADiskThatIsFull(t *testing.T) {
	dir, ctx, now := t.TempDir(), context.Background(), time.Now()
	db, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.NextBoot(); err != nil {
		t.Fatal(err)
	}
	s := NewStore(Options{Persister: db})
	if _, err := s.Add(ctx, dec(ScopeIP, "192.0.2.1", "block", "manual", time.Hour, now)); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(ctx); err != nil {
		t.Fatal(err)
	}

	open := func(writable string) (*DB, *Store) {
		t.Helper()
		db, err := OpenDB(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.SQL().ExecContext(ctx, "PRAGMA query_only = "+writable); err != nil {
			t.Fatal(err)
		}
		decs, next, err := db.Load(now)
		if err != nil {
			t.Fatal(err)
		}
		boot, err := db.NextBoot()
		if err != nil {
			t.Fatal(err)
		}
		return db, NewStore(Options{Persister: db, Initial: decs, NextID: next, Boot: boot})
	}
	db, s = open("ON")
	if s.Len() != 1 || db.Failing() == nil {
		t.Fatalf("%d decisions, failing: %v", s.Len(), db.Failing())
	}
	full := s.Cursor()
	if full >= 1<<53 || full <= 0 {
		t.Errorf("cursor %d", full)
	}
	if _, err := s.Add(ctx, dec(ScopeIP, "192.0.2.2", "block", "manual", time.Hour, now)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, "PRAGMA query_only = OFF"); err != nil { // there is space again
		t.Fatal(err)
	}
	for end := time.Now().Add(15 * time.Second); db.Failing() != nil && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	if err := db.Failing(); err != nil {
		t.Errorf("still failing: %v", err)
	}
	if err := db.Close(ctx); err != nil {
		t.Fatal(err)
	}
	db, s = open("OFF")
	if s.Len() != 2 {
		t.Errorf("%d decisions after another start, want 2", s.Len())
	}
	if _, err := s.Changes(full, Filter{}, 0); !errors.Is(err, ErrCursorExpired) {
		t.Errorf("a bouncer that was there when the disk was full goes on: %v", err)
	}
	// And without anything to save, it is noticed as well.
	_ = db.Close(ctx)
	db, _ = open("ON")
	defer func() { _ = db.Close(ctx) }()
	if _, err := db.SQL().ExecContext(ctx, "PRAGMA query_only = OFF"); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(15 * time.Second); db.Failing() != nil && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	if err := db.Failing(); err != nil {
		t.Errorf("still failing without a change: %v", err)
	}
}
