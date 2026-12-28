package decision

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// Tests of what happens to decisions at the edges of their lifetime: when
// they expire, are replaced, or outlive a restart, a client or an allowlist.

// A shadow decision was enforced for nobody, so its lifetime must not
// pass to the enforcing one that replaces it.
func TestShadowUpgradeTakesNewExpiry(t *testing.T) {
	c := newClock()
	s := NewStore(Options{Now: c.now})
	sh := dec(ScopeIP, "192.0.2.2", "block", OriginFeed, 7*24*time.Hour, c.now())
	sh.Shadow = true
	if _, err := s.Add(context.Background(), sh); err != nil {
		t.Fatal(err)
	}
	up, err := s.Add(context.Background(), dec(ScopeIP, "192.0.2.2", "block", OriginManual, 10*time.Minute, c.now()))
	if err != nil {
		t.Fatal(err)
	}
	if got := up.ExpiresAt.Sub(c.now()); got != 10*time.Minute {
		t.Fatalf("a 10m manual block is enforced for %v", got)
	}
}

// Expired decisions stay until the next sweep, and must not take in new
// ones meanwhile.
func TestAddDoesNotExtendExpiredDecision(t *testing.T) {
	c := newClock()
	s := NewStore(Options{Now: c.now})
	created := 0
	s.OnCreate(func(Decision) { created++ })
	if _, err := s.Add(context.Background(), dec(ScopeIP, "192.0.2.9", "block", OriginManual, time.Hour, c.now())); err != nil {
		t.Fatal(err)
	}
	c.add(time.Hour + 500*time.Millisecond) // expired; the sweeper runs once a second
	d, err := s.Add(context.Background(), dec(ScopeIP, "192.0.2.9", "block", OriginScoring, 4*time.Hour, c.now()))
	if err != nil {
		t.Fatal(err)
	}
	if d.Origin != OriginScoring || created != 2 {
		t.Fatalf("automatic block stored with origin %q (observers told about %d of 2 decisions)", d.Origin, created)
	}
}

func TestShadowAddAfterExpiryIsKept(t *testing.T) {
	c := newClock()
	s := NewStore(Options{Now: c.now})
	_, _ = s.Add(context.Background(), dec(ScopeIP, "192.0.2.9", "block", OriginScoring, time.Hour, c.now()))
	c.add(time.Hour + 500*time.Millisecond)
	sh := dec(ScopeIP, "192.0.2.9", "block", OriginScoring, 4*time.Hour, c.now())
	sh.Shadow = true
	_, _ = s.Add(context.Background(), sh)
	s.Sweep()
	if s.Len() != 1 {
		t.Fatalf("the new shadow decision was lost: %d stored", s.Len())
	}
}

// Renewing keeps the creation time, which the lifetime limit runs from.
func TestRenewedDecisionSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	c := newClock()
	db, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(Options{Now: c.now, Persister: db})
	year := 365 * 24 * time.Hour
	_, _ = s.Add(context.Background(), dec(ScopeIP, "203.0.113.7", "block", OriginManual, year, c.now()))
	c.add(300 * 24 * time.Hour)
	d, _ := s.Add(context.Background(), dec(ScopeIP, "203.0.113.7", "block", OriginManual, year, c.now())) // renewed
	c.add(100 * 24 * time.Hour)
	if _, ok := s.LookupAt(identity.Client{IP: netip.MustParseAddr("203.0.113.7")}, "", c.now()); !ok {
		t.Fatal("not blocked before the restart")
	}
	if err := db.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	db2, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db2.Close(context.Background()) }()
	decs, next, err := db2.Load(c.now())
	if err != nil {
		t.Fatal(err)
	}
	s2 := NewStore(Options{Now: c.now, Persister: db2, Initial: decs, NextID: next})
	if _, ok := s2.LookupAt(identity.Client{IP: netip.MustParseAddr("203.0.113.7")}, "", c.now()); !ok {
		t.Fatalf("the manual block valid until %s was dropped by a restart on %s", d.ExpiresAt.Format(time.DateOnly), c.now().Format(time.DateOnly))
	}
}

// Nothing sweeps decisions that expire while Bindii is stopped.
func TestExpiredRowsArePurgedAtStart(t *testing.T) {
	dir := t.TempDir()
	c := newClock()
	for run := range 3 {
		db, err := OpenDB(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		decs, next, err := db.Load(c.now())
		if err != nil {
			t.Fatal(err)
		}
		s := NewStore(Options{Now: c.now, Persister: db, Initial: decs, NextID: next})
		s.Sweep()
		for i := range 100 {
			_, _ = s.Add(context.Background(), dec(ScopeIP, fmt.Sprintf("10.0.%d.%d", run, i), "block", OriginFeed, time.Hour, c.now()))
		}
		if err := db.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		c.add(24 * time.Hour) // stopped while they expire
	}
	db, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	decs, next, _ := db.Load(c.now())
	s := NewStore(Options{Now: c.now, Persister: db, Initial: decs, NextID: next})
	s.Sweep()
	_ = db.Close(context.Background())
	db, _ = OpenDB(dir, nil)
	defer func() { _ = db.Close(context.Background()) }()
	var rows int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM decisions`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 || s.Len() != 0 {
		t.Fatalf("%d active decisions, %d rows left in the database", s.Len(), rows)
	}
}

func TestCursorFromLostDatabaseIsRefused(t *testing.T) {
	run := func(dir string) *Store {
		db, err := OpenDB(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close(context.Background()) })
		boot, err := db.NextBoot()
		if err != nil {
			t.Fatal(err)
		}
		return NewStore(Options{Persister: db, Boot: boot})
	}
	now := time.Now()
	old := run(t.TempDir())
	_, _ = old.Add(context.Background(), dec(ScopeIP, "192.0.2.1", "block", OriginManual, time.Hour, now))
	cursor := old.Cursor() // what a connected bouncer holds

	fresh := run(t.TempDir())
	missed, _ := fresh.Add(context.Background(), dec(ScopeIP, "192.0.2.2", "block", OriginManual, time.Hour, now))
	_, _ = fresh.Add(context.Background(), dec(ScopeIP, "192.0.2.3", "block", OriginManual, time.Hour, now))
	d, err := fresh.Changes(cursor, Filter{}, 0)
	if !errors.Is(err, ErrCursorExpired) {
		t.Fatalf("stale cursor accepted (err %v): got %d change(s), silently missing the block on %s", err, len(d.New), missed.Value)
	}
}

// The allowlist verdict of an add in flight must not outlive a change of
// the allowlist.
func TestAddDuringAllowlistChange(t *testing.T) {
	s := NewStore(Options{})
	var allowed atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	s.SetExempt(func(Decision) (bool, []string) {
		v := allowed.Load()
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return v, nil
	})
	added := make(chan struct{})
	go func() {
		defer close(added)
		_, _ = s.Add(context.Background(), dec(ScopeIP, "192.0.2.1", "block", OriginScoring, time.Hour, time.Now()))
	}()
	<-entered
	allowed.Store(true) // the operator allowlists the client
	re := make(chan struct{})
	go func() { s.Reexempt(); close(re) }()
	select {
	case <-re:
	case <-time.After(200 * time.Millisecond): // a fix may wait for the add
	}
	close(release)
	<-added
	<-re
	if snap, _ := s.Snapshot(Filter{}); len(snap) != 0 {
		t.Fatalf("bouncers still receive the block on allowlisted %s", snap[0].Value)
	}
}

func TestConcurrentReexemptKeepsNewest(t *testing.T) {
	s := NewStore(Options{})
	_, _ = s.Add(context.Background(), dec(ScopeIP, "192.0.2.1", "block", OriginScoring, time.Hour, time.Now()))
	var allowed, first atomic.Bool
	allowed.Store(true)
	entered, release := make(chan struct{}), make(chan struct{})
	s.SetExempt(func(Decision) (bool, []string) {
		v := allowed.Load()
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return v, nil
	})
	a, b := make(chan struct{}), make(chan struct{})
	go func() { s.ReexemptAddr(netip.MustParseAddr("192.0.2.1")); close(a) }()
	<-entered
	allowed.Store(false) // the operator removes the client from the allowlist
	go func() { s.Reexempt(); close(b) }()
	select {
	case <-b:
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	<-a
	<-b
	if snap, _ := s.Snapshot(Filter{}); len(snap) != 1 {
		t.Fatal("the block is withheld from bouncers although the client is no longer allowlisted")
	}
}

// A detection on an address a feed lists is a decision of its own.
func TestDetectionIsNotEvictedAsFeed(t *testing.T) {
	now := time.Now()
	s := NewStore(Options{MaxDecisions: 1})
	_, _ = s.Add(context.Background(), dec(ScopeIP, "192.0.2.1", "block", OriginFeed, time.Hour, now))
	_, _ = s.Add(context.Background(), dec(ScopeIP, "192.0.2.1", "block", OriginDecoy, 24*time.Hour, now))
	_, err := s.Add(context.Background(), dec(ScopeIP, "192.0.2.2", "block", OriginFeed, time.Hour, now))
	if _, ok := s.Lookup(identity.Client{IP: netip.MustParseAddr("192.0.2.1")}, ""); !ok {
		t.Fatalf("the decoy block was evicted for a feed decision (add error %v)", err)
	}
}

func TestLinkLocalClientMatchesIPDecision(t *testing.T) {
	s := NewStore(Options{})
	if _, err := s.Add(context.Background(), dec(ScopeIP, "fe80::1", "block", OriginManual, time.Hour, time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup(identity.Client{IP: netip.MustParseAddr("fe80::1%eth0")}, ""); !ok {
		t.Fatal("a block on fe80::1 does not match the same client with its zone")
	}
}

func TestTokenCannotRenewItself(t *testing.T) {
	c := &clock{t: time.Now()}
	db, err := OpenDB(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	keys, _ := NewKeys(db.SQL(), 10)
	key, _ := keys.Add(context.Background(), "ops", PermWrite)
	mux := http.NewServeMux()
	NewAPI(APIOptions{Store: NewStore(Options{}), Keys: keys, DB: db, Now: c.now}).Register(mux)
	exchange := func(cred string) (string, int) {
		r := httptest.NewRequest("POST", "/v1/auth/token", http.NoBody)
		r.Header.Set("Authorization", "Bearer "+cred)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var b struct{ Token string }
		_ = json.Unmarshal(w.Body.Bytes(), &b)
		return b.Token, w.Code
	}
	tok, _ := exchange(key)
	for range 100 {
		c.add(14 * time.Minute)
		next, code := exchange(tok)
		if code != http.StatusOK {
			return
		}
		tok = next
	}
	t.Fatal("a leaked 15 minute token was renewed for 23 hours without the key")
}

func TestAuditSurvivesClientDisconnect(t *testing.T) {
	f := newAPI(t)
	f.do(t, "GET", "/v1/heartbeat", f.write, "") // warm the key cache
	tx, err := f.db.SQL().Begin()                // the batch writer holds the only connection like this
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", f.srv.URL+"/v1/decisions",
		strings.NewReader(`{"scope":"ip","value":"198.51.100.9","action":"block","duration":"4h"}`))
	req.Header.Set("Authorization", "Bearer "+f.write)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}
	time.Sleep(200 * time.Millisecond)
	_ = tx.Rollback()
	time.Sleep(500 * time.Millisecond)
	log, err := AuditLog(context.Background(), f.db.SQL(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if f.store.Len() != 1 {
		t.Fatalf("the decision was not added (%d stored)", f.store.Len())
	}
	if len(log) != 1 {
		t.Fatalf("the block was added but the audit table has %d entries", len(log))
	}
}

func TestAuthLimiterIsBounded(t *testing.T) {
	c := newClock()
	l := newAuthLimiter(c.now)
	base := netip.MustParseAddr("2001:db8::").As16()
	for i := range 20000 {
		b := base
		b[13], b[14], b[15] = byte(i>>16), byte(i>>8), byte(i)
		l.fail(netip.AddrFrom16(b).String())
	}
	if len(l.m) > 10001 {
		t.Fatalf("%d addresses remembered within one window", len(l.m))
	}
}

// A client that stops reading must not hold a stream open.
func TestStalledStreamEnds(t *testing.T) {
	db, err := OpenDB(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	keys, _ := NewKeys(db.SQL(), 10)
	key, _ := keys.Add(context.Background(), "fw", PermRead)
	s := NewStore(Options{})
	now := time.Now()
	for i := range 60000 {
		_, _ = s.Add(context.Background(), dec(ScopeIP, fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), "block", OriginFeed, time.Hour, now))
	}
	api := NewAPI(APIOptions{Store: s, Keys: keys, Keepalive: 100 * time.Millisecond})
	mux := http.NewServeMux()
	api.Register(mux)
	srv := httptest.NewServer(mux)
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "GET /v1/decisions/stream?startup=true HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n\r\n", key)
	if _, err := bufio.NewReaderSize(conn, 16).ReadByte(); err != nil { // the stream has started; read no more
		t.Fatal(err)
	}
	if err := keys.Delete(context.Background(), "fw"); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); api.streams.Load() != 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the stream is still open long after its key was revoked")
		}
	}
}

// A bouncer that has everything it wants on an open stream makes no other
// requests. It is there all the same, and no alert may say that it is missing.
func TestOpenStreamCountsAsContact(t *testing.T) {
	db, err := OpenDB(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	keys, err := NewKeys(db.SQL(), 10)
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.Add(t.Context(), "fw", PermRead)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	api := NewAPI(APIOptions{Store: NewStore(Options{}), Keys: keys, Keepalive: 50 * time.Millisecond})
	api.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer api.Shutdown()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/v1/decisions/stream?startup=true", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	go func() { _, _ = io.Copy(io.Discard, resp.Body) }()
	// An hour passes.
	if _, err := db.SQL().Exec(`UPDATE bouncers SET last_seen = ?`, time.Now().Add(-time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	keys.mu.Lock()
	clear(keys.seen)
	keys.mu.Unlock()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		list, err := keys.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		ago := time.Since(list[0].LastSeen)
		if ago < time.Minute {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stream is open, but the bouncer was last seen %s ago", ago.Round(time.Second))
		}
	}
}

func TestCloseReportsLostWrites(t *testing.T) {
	t.Parallel() // waits out SQLite's busy timeout twice
	dir := t.TempDir()
	db, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close(context.Background()) }()
	tx, err := other.SQL().Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO meta (k, v) VALUES ('x', 1)`); err != nil { // another process holds the write lock
		t.Fatal(err)
	}
	s := NewStore(Options{Persister: db})
	_, _ = s.Add(context.Background(), dec(ScopeIP, "192.0.2.1", "block", OriginManual, time.Hour, time.Now()))
	err = db.Close(context.Background())
	_ = tx.Rollback()
	var n int
	_ = other.SQL().QueryRow(`SELECT COUNT(*) FROM decisions`).Scan(&n)
	if n == 0 && err == nil {
		t.Fatal("Close returned nil although the decision was never written")
	}
}

// Cursors are JSON numbers, which many parsers read as doubles.
func TestCursorsFitInDoubles(t *testing.T) {
	for range 20 {
		db, err := OpenDB(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		boot, err := db.NextBoot()
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close(context.Background())
		if last := (boot+1)<<cursorBits - 1; boot < 1 || last >= 1<<53 {
			t.Fatalf("boot %d allows cursor %d", boot, last)
		}
	}
}

// Feeds can ship scenarios of the same name; withdrawing one feed's
// decisions must not take the other's.
func TestSameScenarioFromTwoFeedsStaysApart(t *testing.T) {
	s := NewStore(Options{})
	for _, feed := range []string{"a", "b"} {
		d := dec(ScopeIP, "192.0.2.1", "block", OriginFeed, time.Hour, time.Now())
		d.Scenario, d.Reason = "community/probe", FeedReasonPrefix+feed
		if _, err := s.Add(context.Background(), d); err != nil {
			t.Fatal(err)
		}
	}
	if s.Len() != 2 {
		t.Fatalf("%d decisions, want one per feed", s.Len())
	}
}

// Stopping must not wait for a client that has stopped reading.
func TestShutdownEndsStalledStream(t *testing.T) {
	db, err := OpenDB(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	keys, _ := NewKeys(db.SQL(), 10)
	key, _ := keys.Add(context.Background(), "fw", PermRead)
	s := NewStore(Options{})
	now := time.Now()
	for i := range 60000 {
		_, _ = s.Add(context.Background(), dec(ScopeIP, fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), "block", OriginFeed, time.Hour, now))
	}
	api := NewAPI(APIOptions{Store: s, Keys: keys, Keepalive: time.Hour})
	mux := http.NewServeMux()
	api.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "GET /v1/decisions/stream?startup=true HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n\r\n", key)
	if _, err := bufio.NewReaderSize(conn, 16).ReadByte(); err != nil { // the stream has started; read no more
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // let the write fill the socket buffers
	api.Shutdown()
	for deadline := time.Now().Add(10 * time.Second); api.streams.Load() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the stream outlived Shutdown")
		}
	}
}

func TestIsBusy(t *testing.T) {
	defer func(d time.Duration) { busyTimeout = d }(busyTimeout)
	busyTimeout = 10 * time.Millisecond
	dir := t.TempDir()
	db, err := OpenDB(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	db2, err := OpenDB(dir, nil)
	if err == nil {
		_, err = db2.NextBoot() // the first write
		_ = db2.Close(context.Background())
	}
	if !IsBusy(err) {
		t.Fatalf("a locked database: %v", err)
	}
	_, _ = db.SQL().ExecContext(context.Background(), "ROLLBACK")
	if err := db.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, DBFile), []byte("not a database, whatever it is called"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDB(dir, nil); err == nil || IsBusy(err) || IsBusy(nil) {
		t.Fatalf("a damaged database: %v", err)
	}
}

// The kernel takes keepalives for a process that hangs, so a stream has to end some
// time for its bouncer to be missed.
func TestStreamEndsForWhoHangs(t *testing.T) {
	db, err := OpenDB(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	keys, err := NewKeys(db.SQL(), 10)
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.Add(t.Context(), "fw", PermRead)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	api := NewAPI(APIOptions{Store: NewStore(Options{}), Keys: keys})
	if api.maxAge <= 10*time.Minute || api.maxAge > time.Hour { // the bouncers ask again after ten minutes
		t.Errorf("a stream ends after %s", api.maxAge)
	}
	api.maxAge = 50 * time.Millisecond
	api.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer api.Shutdown()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/decisions/stream", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("the stream goes on: %v", err)
	}
}

// A contact that cannot be saved is one all the same: no alert may say that a
// bouncer is missing because the disk is full.
func TestContactThatCannotBeSaved(t *testing.T) {
	db, err := OpenDB(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	keys, err := NewKeys(db.SQL(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Add(t.Context(), "fw", PermRead); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(`CREATE TRIGGER full BEFORE UPDATE ON bouncers BEGIN SELECT RAISE(ABORT, 'full'); END`); err != nil {
		t.Fatal(err)
	}
	keys.Seen("fw", "192.0.2.1")
	list, err := keys.List(t.Context())
	if err != nil || len(list) != 1 || time.Since(list[0].LastSeen) > time.Minute {
		t.Fatalf("%+v, %v; want a bouncer that was seen just now", list, err)
	}
	// Clocks are coarse on some systems: it may have been used in the instant when it
	// was made.
	keys.mu.Lock()
	keys.seen["fw"] = list[0].CreatedAt
	keys.mu.Unlock()
	if list, err = keys.List(t.Context()); err != nil || !list[0].LastSeen.Equal(list[0].CreatedAt) {
		t.Fatalf("%+v, %v; want a bouncer that was seen when it was made", list, err)
	}
	// Another key with the same name has not been used yet.
	if err := keys.Delete(t.Context(), "fw"); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Add(t.Context(), "fw", PermRead); err != nil {
		t.Fatal(err)
	}
	if list, err = keys.List(t.Context()); err != nil || len(list) != 1 || !list[0].LastSeen.IsZero() {
		t.Fatalf("%+v, %v; want a bouncer that was never seen", list, err)
	}
}
