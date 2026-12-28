package rollout

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"

	"github.com/jusso-dev/bindii/internal/identity"
)

func TestBucketStableAndRotates(t *testing.T) {
	b := NewBucketer([]byte("0123456789abcdef0123456789abcdef"), 24*time.Hour)
	t0 := time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)
	other := NewBucketer([]byte("0123456789abcdef0123456789abcdef"), 24*time.Hour)
	changed, in := 0, 0
	for i := 0; i < 2000; i++ {
		k := fmt.Sprintf("client-%d", i)
		first := b.Bucket(k, t0)
		// Stable across requests within the epoch and across replicas.
		if b.Bucket(k, t0.Add(22*time.Hour)) != first || other.Bucket(k, t0.Add(time.Hour)) != first {
			t.Fatalf("bucket for %s not stable within the epoch", k)
		}
		if b.InCanary(k, 5, t0) {
			in++
		}
		if b.Bucket(k, t0.Add(24*time.Hour)) != first {
			changed++
		}
	}
	// Roughly 5% in canary.
	if in < 50 || in > 170 {
		t.Fatalf("canary share %d of 2000, want about 100", in)
	}
	// Rotation reshuffles most buckets.
	if changed < 1500 {
		t.Fatalf("only %d of 2000 buckets changed after rotation", changed)
	}
	if b.InCanary("x", 0, t0) || !b.InCanary("x", 100, t0) {
		t.Fatal("0% and 100% must be absolute")
	}
}

func TestAllowlistMatching(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "partners.txt")
	if err := os.WriteFile(file, []byte("# partners\n198.51.100.0/24\n2001:db8::1 # single\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewAllowlist(AllowlistSpec{
		CIDRs:      []string{"192.0.2.0/24"},
		CIDRFiles:  []string{file},
		ASNs:       []uint32{64500},
		Paths:      []string{"/healthz", "/status/"},
		UserAgents: []UAEntrySpec{{Match: "Monitor/*", CIDRs: []string{"203.0.113.10"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr
	cases := []struct {
		name string
		c    identity.Client
		path string
		want bool
	}{
		{"cidr", identity.Client{IP: ip("192.0.2.7")}, "/", true},
		{"file cidr", identity.Client{IP: ip("198.51.100.9")}, "/", true},
		{"file addr", identity.Client{IP: ip("2001:db8::1")}, "/", true},
		{"mapped v4", identity.Client{IP: ip("::ffff:192.0.2.7")}, "/", true},
		{"asn", identity.Client{IP: ip("8.8.8.8"), ASN: 64500}, "/", true},
		{"path", identity.Client{IP: ip("8.8.8.8")}, "/healthz", true},
		{"path prefix", identity.Client{IP: ip("8.8.8.8")}, "/status/db", true},
		{"path no partial", identity.Client{IP: ip("8.8.8.8")}, "/healthz2", false},
		{"ua from network", identity.Client{IP: ip("203.0.113.10"), UserAgent: "Monitor/2.0"}, "/", true},
		{"spoofed ua", identity.Client{IP: ip("203.0.113.11"), UserAgent: "Monitor/2.0"}, "/", false},
		{"other", identity.Client{IP: ip("8.8.8.8")}, "/", false},
	}
	for _, tc := range cases {
		if _, got := a.Match(tc.c, tc.path); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
	if _, err := NewAllowlist(AllowlistSpec{UserAgents: []UAEntrySpec{{Match: "Bot"}}}); err == nil {
		t.Fatal("a user agent without networks must be rejected")
	}
	if _, err := NewAllowlist(AllowlistSpec{CIDRFiles: []string{filepath.Join(dir, "missing")}}); err == nil {
		t.Fatal("missing CIDR file must fail")
	}
}

type mockResolver struct {
	ptr   map[string][]string
	fwd   map[string][]net.IPAddr
	delay time.Duration
	calls atomic.Int64
}

func (m *mockResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	m.calls.Add(1)
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if v, ok := m.ptr[addr]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
}

func (m *mockResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if v, ok := m.fwd[host]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

const googleUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

func TestBotVerification(t *testing.T) {
	res := &mockResolver{
		ptr: map[string][]string{
			"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."},
			"66.249.66.2": {"crawl-66-249-66-2.googlebot.com."},   // forward mismatch
			"203.0.113.5": {"evil.example.com."},                  // wrong suffix
			"203.0.113.6": {"googlebot.com.evil.example."},        // suffix trick
			"34.1.2.3":    {"3.2.1.34.bc.googleusercontent.com."}, // Google Cloud VM
		},
		fwd: map[string][]net.IPAddr{
			"crawl-66-249-66-1.googlebot.com":   {{IP: net.ParseIP("66.249.66.1")}},
			"crawl-66-249-66-2.googlebot.com":   {{IP: net.ParseIP("66.249.66.99")}},
			"evil.example.com":                  {{IP: net.ParseIP("203.0.113.5")}},
			"3.2.1.34.bc.googleusercontent.com": {{IP: net.ParseIP("34.1.2.3")}},
		},
	}
	v := NewBotVerifier([]string{"google", "bing"}, res, time.Hour, time.Second)
	ip := netip.MustParseAddr
	if p, ok := v.Check(ip("66.249.66.1"), googleUA); !ok || p != "google" {
		t.Fatal("valid googlebot not verified")
	}
	for _, a := range []string{"66.249.66.2", "203.0.113.5", "203.0.113.6", "198.51.100.1", "34.1.2.3"} {
		if _, ok := v.Check(ip(a), googleUA); ok {
			t.Errorf("%s must not verify", a)
		}
	}
	// A user agent that claims nothing is never looked up.
	if _, ok := v.Check(ip("66.249.66.1"), "curl/8"); ok {
		t.Fatal("non-crawler UA verified")
	}
	// Bingbot UA from a Google IP: wrong provider.
	if _, ok := v.Check(ip("66.249.66.1"), "Mozilla/5.0 (compatible; bingbot/2.0)"); ok {
		t.Fatal("provider mismatch verified")
	}

	// Async path: first call never blocks and returns false; the result is
	// cached, including negative results.
	if _, ok := v.Verified(ip("66.249.66.1"), googleUA); ok {
		t.Fatal("first request must be treated as unverified")
	}
	v.Wait()
	if _, ok := v.Verified(ip("66.249.66.1"), googleUA); !ok {
		t.Fatal("verified result not cached")
	}
	before := res.calls.Load()
	v.Verified(ip("203.0.113.5"), googleUA)
	v.Wait()
	v.Verified(ip("203.0.113.5"), googleUA)
	v.Wait()
	if res.calls.Load()-before != 1 {
		t.Fatalf("negative result not cached: %d lookups", res.calls.Load()-before)
	}
}

func TestBotVerificationTimeout(t *testing.T) {
	res := &mockResolver{delay: 2 * time.Second, ptr: map[string][]string{"66.249.66.1": {"crawl.googlebot.com."}},
		fwd: map[string][]net.IPAddr{"crawl.googlebot.com": {{IP: net.ParseIP("66.249.66.1")}}}}
	v := NewBotVerifier([]string{"google"}, res, time.Hour, time.Second)
	start := time.Now()
	if _, ok := v.Verified(netip.MustParseAddr("66.249.66.1"), googleUA); ok {
		t.Fatal("unexpected verification")
	}
	if time.Since(start) > 900*time.Millisecond { // it takes a second at least if it waits
		t.Fatal("Verified blocked on DNS")
	}
	v.Wait()
	if _, ok := v.Verified(netip.MustParseAddr("66.249.66.1"), googleUA); ok {
		t.Fatal("timed out lookup must count as unverified")
	}
}

// RFC 9421 Appendix B.2.6 (ed25519).
func TestSignatureBaseRFC9421Vector(t *testing.T) {
	x, _ := base64.RawURLEncoding.DecodeString("JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs")
	r := httptest.NewRequest("POST", "http://example.com/foo?param=Value&Pet=dog", strings.NewReader(`{"hello": "world"}`))
	r.Header.Set("Date", "Tue, 20 Apr 2021 02:07:55 GMT")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Length", "18")
	in, err := parseDict(`sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`)
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := parseDict(`sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:`)
	if err != nil {
		t.Fatal(err)
	}
	base, err := signatureBase(r, in[0], nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(x), []byte(base), sigs[0].Item.Val.([]byte)) {
		t.Fatalf("RFC 9421 vector did not verify; base:\n%s", base)
	}
}

type signer struct {
	priv ed25519.PrivateKey
	kid  string
}

func newSigner(t *testing.T) signer {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{priv: priv, kid: Thumbprint(pub)}
}

func (s signer) jwks() []byte {
	pub := s.priv.Public().(ed25519.PublicKey)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub), "use": "sig"}}})
	return b
}

// sign signs r per Web Bot Auth with the given directory and validity.
func (s signer) sign(t *testing.T, r *http.Request, dir string, created, expires time.Time, tag, nonce string) {
	t.Helper()
	r.Header.Set("Signature-Agent", `agent1="`+dir+`"`)
	params := fmt.Sprintf(`;created=%d;expires=%d;keyid="%s";alg="ed25519";tag="%s"`, created.Unix(), expires.Unix(), s.kid, tag)
	if nonce != "" {
		params += `;nonce="` + nonce + `"`
	}
	input := `sig1=("@authority" "signature-agent";key="agent1")` + params
	r.Header.Set("Signature-Input", input)
	in, err := parseDict(input)
	if err != nil {
		t.Fatal(err)
	}
	agents, _ := parseDict(r.Header.Get("Signature-Agent"))
	base, err := signatureBase(r, in[0], agents, true)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, []byte(base)))+":")
}

func TestWebBotAuth(t *testing.T) {
	s := newSigner(t)
	var hits atomic.Int64
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/http-message-signatures-directory+json")
		_, _ = w.Write(s.jwks())
	}))
	defer ts.Close()
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	v, err := NewWebBotAuth(WebBotAuthOptions{Directories: []string{ts.URL + "/.well-known/http-message-signatures-directory"},
		Client: ts.Client(), Now: clock, CacheTTL: time.Hour, Authorities: []string{"shop.example"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); v.Run(ctx) }()
	defer func() { cancel(); wg.Wait() }()
	deadline := time.Now().Add(5 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	req := func() *http.Request { return httptest.NewRequest("GET", "https://shop.example/products", nil) }

	r := req()
	s.sign(t, r, ts.URL, now.Add(-time.Minute), now.Add(time.Hour), "web-bot-auth", "n1")
	if origin, err := v.Verify(r, true); err != nil || origin != strings.Replace(ts.URL, "127.0.0.1", "127.0.0.1", 1) {
		t.Fatalf("valid signature rejected: %v (%s)", err, origin)
	}
	// Replay of the same nonce.
	if _, err := v.Verify(r, true); err == nil {
		t.Fatal("replayed nonce accepted")
	}
	// Plain HTTP.
	r = req()
	s.sign(t, r, ts.URL, now.Add(-time.Minute), now.Add(time.Hour), "web-bot-auth", "")
	if _, err := v.Verify(r, false); err == nil {
		t.Fatal("signature over plain HTTP accepted")
	}
	// Expired.
	r = req()
	s.sign(t, r, ts.URL, now.Add(-3*time.Hour), now.Add(-2*time.Hour), "web-bot-auth", "")
	if _, err := v.Verify(r, true); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired signature: %v", err)
	}
	// Validity longer than 24h.
	r = req()
	s.sign(t, r, ts.URL, now.Add(-time.Minute), now.Add(48*time.Hour), "web-bot-auth", "")
	if _, err := v.Verify(r, true); err == nil {
		t.Fatal("over-long validity accepted")
	}
	// Wrong tag.
	r = req()
	s.sign(t, r, ts.URL, now.Add(-time.Minute), now.Add(time.Hour), "other", "")
	if _, err := v.Verify(r, true); err == nil {
		t.Fatal("wrong tag accepted")
	}
	// Untrusted directory: never fetched, never trusted.
	before := hits.Load()
	r = req()
	s.sign(t, r, "https://attacker.example", now.Add(-time.Minute), now.Add(time.Hour), "web-bot-auth", "")
	if _, err := v.Verify(r, true); err == nil || !strings.Contains(err.Error(), "trusted") {
		t.Fatalf("untrusted directory: %v", err)
	}
	// Tampered authority.
	r = req()
	s.sign(t, r, ts.URL, now.Add(-time.Minute), now.Add(time.Hour), "web-bot-auth", "")
	r.Host = "other.example"
	if _, err := v.Verify(r, true); err == nil {
		t.Fatal("tampered request accepted")
	}
	// Unknown key from a trusted directory.
	other := newSigner(t)
	r = req()
	other.sign(t, r, ts.URL, now.Add(-time.Minute), now.Add(time.Hour), "web-bot-auth", "")
	if _, err := v.Verify(r, true); err == nil {
		t.Fatal("unknown key accepted")
	}
	// Signature-Agent not covered.
	r = req()
	s.sign(t, r, ts.URL, now.Add(-time.Minute), now.Add(time.Hour), "web-bot-auth", "")
	r.Header.Set("Signature-Input", strings.Replace(r.Header.Get("Signature-Input"), ` "signature-agent";key="agent1"`, "", 1))
	if _, err := v.Verify(r, true); err == nil {
		t.Fatal("uncovered Signature-Agent accepted")
	}
	// No headers.
	if _, err := v.Verify(req(), true); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("no headers: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if hits.Load()-before > 1 {
		t.Fatalf("verification triggered %d fetches", hits.Load()-before)
	}

	if _, err := NewWebBotAuth(WebBotAuthOptions{Directories: []string{"http://insecure.example/keys"}, Authorities: []string{"shop.example"}}); err == nil {
		t.Fatal("http directory accepted")
	}
}

func TestDirectoryRejectsOversize(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[` + strings.Repeat(" ", maxDirectoryBytes) + `]}`))
	}))
	defer ts.Close()
	v, err := NewWebBotAuth(WebBotAuthOptions{Directories: []string{ts.URL}, Authorities: []string{"shop.example"}, Client: ts.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.load(context.Background(), ts.URL, ts.URL); err == nil {
		t.Fatal("oversize directory accepted")
	}
}

func TestStructuredFieldsRoundTrip(t *testing.T) {
	in := `sig1=("@authority" "signature-agent";key="agent1");created=1;expires=2;keyid="a\"b";tag="web-bot-auth"`
	d, err := parseDict(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := d[0].Key + "=" + serInner(d[0].Inner, d[0].Params); got != in {
		t.Fatalf("round trip:\n%s\n%s", got, in)
	}
	for _, bad := range []string{`sig1=(`, `sig1=("a"`, `Sig=1`, `a=1,`, `a="\x"`, `a=:!!:`} {
		if _, err := parseDict(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func breakerFor(clock *fakeClock) *Breaker {
	return NewBreaker(BreakerSettings{Enabled: true, Window: 10 * time.Minute, MaxRate: 0.05, Multiplier: 5,
		MinRequests: 100, Cooldown: time.Hour, ScenarioShare: 0.8}, clock.now)
}

// feed records n requests per 10s bucket for d with the given would rate.
func feed(b *Breaker, c *fakeClock, d time.Duration, perBucket int, rate float64, scenario string) {
	for el := time.Duration(0); el < d; el += bucketWidth {
		would := int(float64(perBucket) * rate)
		for i := 0; i < perBucket; i++ {
			b.Record(i < would, scenario, netip.Prefix{})
		}
		c.add(bucketWidth)
	}
}

func TestBreakerTripsAndResumes(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	b := breakerFor(clock)
	var events []Event
	b.OnChange(func(e Event) { events = append(events, e) })

	feed(b, clock, 10*time.Minute, 20, 0.01, "s")
	b.Evaluate(true)
	if b.Tripped() {
		t.Fatal("tripped at normal rate")
	}
	// Spike to 20%: trips on max_block_rate.
	feed(b, clock, 10*time.Minute, 20, 0.2, "s")
	b.Evaluate(false)
	if b.Tripped() {
		t.Fatal("tripped in shadow mode")
	}
	b.Evaluate(true)
	if !b.Tripped() || len(events) != 1 || !events[0].Tripped {
		t.Fatalf("expected a trip, events %+v", events)
	}
	// No auto resume configured: stays tripped even after the cooldown.
	feed(b, clock, 2*time.Hour, 20, 0.0, "s")
	b.Evaluate(true)
	if !b.Tripped() {
		t.Fatal("resumed without auto_resume")
	}
	if !b.Resume() || b.Tripped() || len(events) != 2 || events[1].By != "operator" {
		t.Fatalf("operator resume failed: %+v", events)
	}
	if b.Resume() {
		t.Fatal("second resume must report not tripped")
	}
}

func TestBreakerNoTripOnPromotionWithSteadyRate(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	b := breakerFor(clock)
	// A day at a steady 2% would-be rate (shadow or canary), then enforce:
	// the rate is mode independent, so nothing changes.
	feed(b, clock, 24*time.Hour, 20, 0.02, "s")
	b.Evaluate(true)
	if b.Tripped() {
		t.Fatalf("tripped on a steady rate: %+v", b.State())
	}
}

func TestBreakerNoAutoResumeWithoutTraffic(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	b := breakerFor(clock)
	s := b.settings
	s.AutoResume = true
	b.Apply(s)
	b.Restore(State{Tripped: true, TrippedAt: clock.now().Add(-2 * time.Hour)})
	b.Evaluate(true)
	if !b.Tripped() {
		t.Fatal("auto resumed with no traffic to judge")
	}
}

func TestBotVerificationTransientErrors(t *testing.T) {
	res := &mockResolver{ptr: map[string][]string{"66.249.66.1": {"crawl.googlebot.com."}},
		fwd: map[string][]net.IPAddr{"crawl.googlebot.com": {{IP: net.ParseIP("66.249.66.1")}}}}
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	v := NewBotVerifier([]string{"google"}, res, 24*time.Hour, 20*time.Millisecond)
	v.now = clock.now
	ip := netip.MustParseAddr("66.249.66.1")
	v.Verified(ip, googleUA)
	v.Wait()
	// Refresh times out: the crawler stays verified, and the error is
	// retried after a minute rather than cached for the TTL.
	clock.add(25 * time.Hour)
	res.delay = time.Second
	v.Verified(ip, googleUA)
	v.Wait()
	if _, ok := v.Verified(ip, googleUA); !ok {
		t.Fatal("verified crawler lost verification on a DNS timeout")
	}
	v.Wait()
	// A first lookup that times out is retried soon.
	other := netip.MustParseAddr("66.249.66.9")
	v.Verified(other, googleUA)
	v.Wait()
	calls := res.calls.Load()
	clock.add(2 * time.Minute)
	v.Verified(other, googleUA)
	v.Wait()
	if res.calls.Load() == calls {
		t.Fatal("transient error cached for the full TTL")
	}
}

func TestBotCacheEvictsUnverifiedFirst(t *testing.T) {
	res := &mockResolver{ptr: map[string][]string{"66.249.66.1": {"crawl.googlebot.com."}},
		fwd: map[string][]net.IPAddr{"crawl.googlebot.com": {{IP: net.ParseIP("66.249.66.1")}}}}
	v := NewBotVerifier([]string{"google"}, res, time.Hour, time.Second)
	v.max = 8
	good := netip.MustParseAddr("66.249.66.1")
	v.Verified(good, googleUA)
	v.Wait()
	for i := 0; i < 200; i++ {
		v.Verified(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), googleUA)
		v.Wait()
	}
	if _, ok := v.Verified(good, googleUA); !ok {
		t.Fatal("spoofed crawler flood evicted a verified crawler")
	}
}

func TestBreakerMinRequestsAndAutoResumeHysteresis(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	b := breakerFor(clock)
	// Too few requests to judge.
	feed(b, clock, 10*time.Minute, 1, 1, "s")
	b.Evaluate(true)
	if b.Tripped() {
		t.Fatal("tripped below min_requests")
	}
	s := b.settings
	s.AutoResume = true
	b.Apply(s)
	feed(b, clock, 10*time.Minute, 20, 0.5, "s")
	b.Evaluate(true)
	if !b.Tripped() {
		t.Fatal("no trip")
	}
	// After the cooldown but rates still above half the threshold: stays.
	feed(b, clock, 70*time.Minute, 20, 0.05, "s")
	b.Evaluate(true)
	if !b.Tripped() {
		t.Fatal("resumed while rate is at the threshold (no hysteresis)")
	}
	feed(b, clock, 10*time.Minute, 20, 0.0, "s")
	b.Evaluate(true)
	if b.Tripped() {
		t.Fatal("did not auto resume once normal")
	}
	if b.State().ResumedBy != "auto" {
		t.Fatalf("resumed by %q", b.State().ResumedBy)
	}
}

func TestBreakerBaselineMultiplier(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	b := breakerFor(clock)
	// Two hours at 0.5%.
	feed(b, clock, 2*time.Hour, 200, 0.005, "s")
	b.Evaluate(true)
	if b.Tripped() {
		t.Fatal("tripped on baseline traffic")
	}
	// 4%: below max_rate 5% but 8x the baseline.
	feed(b, clock, 10*time.Minute, 200, 0.04, "s")
	b.Evaluate(true)
	if !b.Tripped() || !strings.Contains(b.State().Reason, "baseline") {
		t.Fatalf("multiplier trip missing: %+v", b.State())
	}
}

func TestBreakerScenarioUpdateShare(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	b := breakerFor(clock)
	feed(b, clock, 10*time.Minute, 20, 0.0, "")
	b.NoteUpdate("scenarios", []string{"feed/new-rule"})
	// 3%: below 5% but over half of it, and all from the updated scenario.
	feed(b, clock, 3*time.Minute, 100, 0.03, "feed/new-rule")
	b.Evaluate(true)
	if !b.Tripped() || !strings.Contains(b.State().Reason, "update") {
		t.Fatalf("update spike did not trip: %+v", b.State())
	}
}

func TestStateAndResumeFiles(t *testing.T) {
	dir := t.TempDir()
	p := Persisted{Mode: "enforce", Breaker: State{Tripped: true, Reason: "x"}}
	if err := SaveState(dir, p); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(dir)
	if err != nil || !got.Breaker.Tripped || got.Mode != "enforce" {
		t.Fatalf("load: %+v %v", got, err)
	}
	st, _ := os.Stat(filepath.Join(dir, StateFile))
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v", st.Mode().Perm())
	}
	if TakeResume(dir) {
		t.Fatal("resume without request")
	}
	if err := RequestResume(dir); err != nil {
		t.Fatal(err)
	}
	if !TakeResume(dir) || TakeResume(dir) {
		t.Fatal("resume request must be consumed once")
	}
}

func TestReporterFalsePositives(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	r := NewReporter(t0)
	bad := netip.MustParseAddr("203.0.113.1")
	fp := netip.MustParseAddr("203.0.113.2")
	r.Record(Observation{Time: t0, IP: bad, Action: "block", Scenario: "a", Outcome: "shadow", Path: "/x"})
	r.Record(Observation{Time: t0, IP: fp, Action: "challenge", Scenario: "b", Outcome: "shadow", Path: "/y"})
	r.Record(Observation{Time: t0, IP: netip.MustParseAddr("192.0.2.1"), Action: "block", Outcome: "allowlisted", Allowlisted: "cidr 192.0.2.0/24"})
	for i := 1; i <= 12; i++ {
		r.Request()
		r.Clean(fp, t0.Add(time.Duration(i)*10*time.Second))
	}
	rep := r.Snapshot(t0.Add(time.Hour))
	if rep.WouldEnforce != 2 || rep.FlaggedClients != 2 || rep.PossibleFalsePositives != 1 || rep.FalsePositives[0].IP != fp.String() {
		t.Fatalf("report: %+v", rep)
	}
	if len(rep.Allowlisted) != 1 {
		t.Fatalf("allowlisted: %+v", rep.Allowlisted)
	}
	dir := t.TempDir()
	if err := r.Save(dir, t0); err != nil {
		t.Fatal(err)
	}
	loaded, ok, err := LoadReport(dir)
	if err != nil || !ok || loaded.WouldEnforce != 2 {
		t.Fatalf("load report: %+v %v", loaded, err)
	}
	r2 := NewReporter(t0)
	r2.Seed(loaded)
	if again := r2.Snapshot(t0); again.WouldEnforce != 2 || again.FlaggedClients != 2 || again.PossibleFalsePositives != 1 {
		t.Fatalf("after a restart: %+v", again)
	}
}

func TestBotVerificationStaleWhileRevalidate(t *testing.T) {
	res := &mockResolver{ptr: map[string][]string{"66.249.66.1": {"crawl.googlebot.com."}},
		fwd: map[string][]net.IPAddr{"crawl.googlebot.com": {{IP: net.ParseIP("66.249.66.1")}}}}
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	v := NewBotVerifier([]string{"google"}, res, time.Hour, time.Second)
	v.now = clock.now
	ip := netip.MustParseAddr("66.249.66.1")
	v.Verified(ip, googleUA)
	v.Wait()
	clock.add(2 * time.Hour)
	res.delay = 200 * time.Millisecond
	// Expired: still verified while the refresh runs.
	if _, ok := v.Verified(ip, googleUA); !ok {
		t.Fatal("verified crawler briefly unverified at refresh")
	}
	if _, ok := v.Verified(ip, googleUA); !ok {
		t.Fatal("verified crawler unverified during refresh")
	}
	v.Wait()
}

func TestAllowlistCleanPathAndASNFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "asns.txt")
	_ = os.WriteFile(f, []byte("AS64501\n64502 # partner\n"), 0o600)
	a, err := NewAllowlist(AllowlistSpec{ASNFiles: []string{f}, Paths: []string{"/status/"}})
	if err != nil {
		t.Fatal(err)
	}
	c := identity.Client{IP: netip.MustParseAddr("8.8.8.8")}
	for p, want := range map[string]bool{"/status/db": true, "/status/../admin": false, "/status/./x": true, "/status": false} {
		if _, got := a.Match(c, p); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
	for _, asn := range []uint32{64501, 64502} {
		if _, ok := a.Match(identity.Client{IP: netip.MustParseAddr("8.8.8.8"), ASN: asn}, "/"); !ok {
			t.Errorf("ASN %d from file not allowlisted", asn)
		}
	}
	_ = os.WriteFile(f, []byte("ASX\n"), 0o600)
	if _, err := NewAllowlist(AllowlistSpec{ASNFiles: []string{f}}); err == nil {
		t.Fatal("bad ASN accepted")
	}
}

func TestPrefixSetLongestLengths(t *testing.T) {
	a, err := NewAllowlist(AllowlistSpec{CIDRs: []string{"10.0.0.0/8", "10.1.2.3", "2001:db8::/32"}})
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"10.200.0.1": true, "10.1.2.3": true, "11.0.0.1": false, "2001:db8::5": true, "2001:db9::1": false} {
		if _, got := a.Match(identity.Client{IP: netip.MustParseAddr(ip)}, "/"); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

func TestWebBotAuthLegacyAgentAndTokenAlg(t *testing.T) {
	if sfText(sfToken("web-bot-auth")) != "web-bot-auth" || sfText(int64(1)) != "" {
		t.Fatal("sfText")
	}
	in, err := parseDict(`sig1=("@authority");created=1;expires=2;keyid="k";alg=ed25519;tag="web-bot-auth"`)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := param(in[0].Params, "alg"); v != sfToken("ed25519") {
		t.Fatalf("alg token: %#v", v)
	}
	ag, err := parseAgents(`"https://signer.example"`)
	if err != nil || len(ag) != 1 || agentURL(ag[0]) != "https://signer.example" {
		t.Fatalf("legacy agent: %+v %v", ag, err)
	}
	ag, err = parseAgents(`sig1="https://signer.example/card";type=cimd`)
	if err != nil || agentURL(ag[0]) != "" {
		t.Fatalf("unsupported member type must be skipped: %+v", ag)
	}
}

// An IPv4-mapped network means the IPv4 network, as validation reads it.
func TestAllowlistMappedCIDR(t *testing.T) {
	const cidr = "::ffff:192.0.2.0/120"
	p, err := config.ParsePrefixOrAddr(cidr)
	if err != nil || p.String() != "192.0.2.0/24" {
		t.Fatalf("validation: %s %v", p, err)
	}
	a, err := NewAllowlist(AllowlistSpec{CIDRs: []string{cidr}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Match(identity.Client{IP: netip.MustParseAddr("192.0.2.5")}, "/"); !ok {
		t.Fatalf("%s passed validation as %s but allowlists nobody", cidr, p)
	}
}

// The clean streak that suggests a false positive starts at the latest
// detection, not the first.
func TestFalsePositiveSpanIgnoresLatestDetection(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	r := NewReporter(t0)
	ip := netip.MustParseAddr("203.0.113.1")
	r.Record(Observation{Time: t0, IP: ip, Action: "block", Outcome: "shadow"})
	again := t0.Add(10 * time.Minute)
	r.Record(Observation{Time: again, IP: ip, Action: "block", Outcome: "shadow"})
	for i := 1; i <= 10; i++ {
		r.Clean(ip, again.Add(time.Duration(i)*100*time.Millisecond))
	}
	if rep := r.Snapshot(again.Add(2 * time.Second)); rep.PossibleFalsePositives != 0 {
		t.Fatalf("attacker detected 2s ago reported as a possible false positive: %+v", rep.FalsePositives)
	}
}

func TestWebBotAuthRejectsAmbiguousSetup(t *testing.T) {
	own := []string{"shop.example"}
	for name, o := range map[string]WebBotAuthOptions{
		"two directories on one host": {Directories: []string{"https://keys.example/bot-a", "https://keys.example/bot-b"}, Authorities: own},
		"credentials in the URL":      {Directories: []string{"https://user:pw@keys.example/"}, Authorities: own},
		"no host":                     {Directories: []string{"https:///keys"}, Authorities: own},
		"no authorities":              {Directories: []string{"https://keys.example/"}},
	} {
		if _, err := NewWebBotAuth(o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestOwnAuthority(t *testing.T) {
	w, err := NewWebBotAuth(WebBotAuthOptions{Directories: []string{"https://keys.example/"}, Authorities: []string{"Shop.example", "*.apps.example"}})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"shop.example": true, "SHOP.example:8443": true, "shop.example.": true, "a.apps.example": true, "a.b.apps.example": true,
		"apps.example": false, "evilapps.example": false, "shop.example.evil.example": false, "evil.example": false, "": false, "[::1]:443": false,
	} {
		if got := w.ownAuthority(host); got != want {
			t.Errorf("%q: %v, want %v", host, got, want)
		}
	}
}

// Directories must be refreshed every TTL. A check once per TTL finds one
// fetched a moment after the previous check not quite stale, every time.
func TestDirectoriesRefreshEveryTTL(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer ts.Close()
	now := time.Unix(1_800_000_000, 0)
	w, err := NewWebBotAuth(WebBotAuthOptions{Directories: []string{ts.URL}, Authorities: []string{"shop.example"}, Client: ts.Client(),
		CacheTTL: time.Hour, Now: func() time.Time { now = now.Add(time.Millisecond); return now }})
	if err != nil {
		t.Fatal(err)
	}
	w.fetch(context.Background(), ts.URL)
	start := now
	for at := refreshInterval(w.ttl); at <= 10*w.ttl; at += refreshInterval(w.ttl) {
		now = start.Add(at)
		w.refreshStale(context.Background(), []string{ts.URL})
	}
	if got := hits.Load(); got < 8 {
		t.Fatalf("%d fetches in ten TTLs", got)
	}
}

// RFC 8941: a repeated dictionary key or parameter overwrites the earlier one.
func TestStructuredFieldsLastValueWins(t *testing.T) {
	d, err := parseDict(`a=1;p=1;q=2;p=3, b=2, a=("x");r`)
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 2 || d[0].Key != "a" || d[0].Inner == nil || d[1].Key != "b" {
		t.Fatalf("%+v", d)
	}
	d, err = parseDict(`a=1;p=1;q=2;p=3`)
	if err != nil || len(d[0].Item.Params) != 2 {
		t.Fatalf("%+v %v", d, err)
	}
	if v, _ := param(d[0].Item.Params, "p"); v != int64(3) {
		t.Fatalf("p = %v", v)
	}
}

// google-proxy-* hosts fetch on behalf of a visitor, who may choose the
// user agent. They are Google's, but they are not Googlebot.
func TestGoogleProxyIsNotGooglebot(t *testing.T) {
	const host = "google-proxy-66-249-81-1.google.com"
	res := &mockResolver{
		ptr: map[string][]string{"66.249.81.1": {host + "."}, "66.249.66.1": {"geo-crawl-66-249-66-1.geo.googlebot.com."}},
		fwd: map[string][]net.IPAddr{host: {{IP: net.ParseIP("66.249.81.1")}}, "geo-crawl-66-249-66-1.geo.googlebot.com": {{IP: net.ParseIP("66.249.66.1")}}},
	}
	v := NewBotVerifier([]string{"google"}, res, time.Hour, time.Second)
	if _, ok := v.Check(netip.MustParseAddr("66.249.81.1"), googleUA); ok {
		t.Error("a user-triggered fetcher was verified as Googlebot")
	}
	if _, ok := v.Check(netip.MustParseAddr("66.249.66.1"), googleUA); !ok {
		t.Error("Googlebot was not verified")
	}
}

func TestAllowlistPathTricks(t *testing.T) {
	a, err := NewAllowlist(AllowlistSpec{Paths: []string{"/status/", "/healthz"}})
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{
		"/status/": true, "/status/db": true, "/status/a;v=1/b": true, "/healthz": true, "/healthz;x": true,
		"/status/../admin": false, "/status/..;/admin": false, "/status/..;a=b/admin": false, `/status/..\admin`: false, `/status\..\admin`: false,
		"/statuses": false, "/healthz/x": false, "/admin": false,
	} {
		if _, got := a.Match(identity.Client{}, p); got != want {
			t.Errorf("%q: %v, want %v", p, got, want)
		}
	}
}

func TestOversizedListIsRefused(t *testing.T) {
	f := filepath.Join(t.TempDir(), "nets.txt")
	if err := os.WriteFile(f, []byte("10.0.0.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(f, maxListBytes+1); err != nil { // sparse
		t.Fatal(err)
	}
	if _, err := NewAllowlist(AllowlistSpec{CIDRFiles: []string{f}}); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("read in part: %v", err)
	}
}

// An allowlisted prefix must not carry a request to another path, however
// the upstream reads it.
func TestPathPrefixCannotBeLeft(t *testing.T) {
	a, err := NewAllowlist(AllowlistSpec{Paths: []string{"/status/", "/healthz"}})
	if err != nil {
		t.Fatal(err)
	}
	match := func(target string) bool {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			t.Fatal(err)
		}
		_, ok := a.Match(identity.Client{}, u.Path)
		return ok
	}
	for _, p := range []string{"/status/", "/status/db", "/status/a%20b", "/status/a..b/..c", "/status;v=1/db", "/healthz", "/healthz;v=1", "/status/save-50%25.pdf", "/status/50%25", "/status/a%25zz"} {
		if !match(p) {
			t.Errorf("%s is not allowlisted", p)
		}
	}
	// To new URL(req.url, base) in Node, the first of these is the page /admin.
	for _, p := range []string{"//status/admin", "///status/admin", "/%2Fstatus/admin", "/%252fstatus/admin", "/%5Cstatus/admin", "//healthz", "/%5C%5Cstatus/admin",
		"/.//status/admin", "/%2e//status/admin", "/;/status/admin", "/;x\\status/admin", "/status/..%09/admin", "/status/.%0a./admin", "/status/.%250d./admin",
		"/status/..%3f", "/status/..%23x", "/status/..%20", "/status/..%00", "/status/..%253f"} {
		if match(p) {
			t.Errorf("%s is allowlisted, and may lead to another page", p)
		}
	}
	if !match("/status//admin") {
		t.Error("two slashes further on lead nowhere else")
	}
	for _, p := range []string{"/status", "/status/../admin", "/status/..;/admin", "/status/%2e%2e/admin", "/status/..%2fadmin", "/status/%2e%2e;x=1/admin", "/status/..%5cadmin",
		"/status//../admin", "/status/x/../../admin", "/status/%252e%252e/admin", "/status/..%252fadmin", "/status/%25252e%25252e/admin", "/status/%252E%252E%252Fadmin", "/status/..%253b/admin", "/status/..%255cadmin", "/status/x;%252f..%252f..%252fadmin", "/status/%252e%252e%252fadmin/../x", "/status/%25%2532e%25%2532e/admin", "/healthz;%252f..%252fadmin", "/healthz/%252e%252e/admin", "/admin/../status/", "/admin/..;/status/", "/admin/..%5cstatus/", "/admin/%252e%252e/status/", "/index.php/..;/healthz", "/status/x/../db", "/status/%2525252525252e"} {
		if match(p) {
			t.Errorf("%s is allowlisted", p)
		}
	}
}

// Staged content is judged as the live breaker would have judged it: by each
// window, not only by the average since the trial began, in which a spike
// towards the end disappears.
func TestStagedSpikeLateInTheTrial(t *testing.T) {
	for name, c := range map[string]struct {
		perBucket int // staged matches among 100 requests, in the last window
		clean     bool
	}{"a spike": {20, false}, "below the thresholds": {1, true}} {
		clock := &fakeClock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
		b := breakerFor(clock)
		since := clock.now()
		trial := func(d time.Duration, staged int) (clean bool) {
			clean = true
			for end := clock.now().Add(d); clock.now().Before(end); clock.add(bucketWidth) {
				for i := range 100 {
					b.Record(false, "", netip.Prefix{})
					if i < staged {
						b.RecordStaged("feed/new@staged", netip.Prefix{})
					}
				}
				ok, _ := b.StagedClean([]string{"feed/new@staged"}, since)
				clean = clean && ok
			}
			return clean
		}
		if !trial(12*time.Hour, 0) {
			t.Fatalf("%s: judged guilty before it did anything", name)
		}
		if got := trial(b.Window(), c.perBucket); got != c.clean {
			t.Errorf("%s: clean = %v, want %v", name, got, c.clean)
		}
	}
}

// While an attack is blocked by what is live, a version on trial that matches
// next to nothing must not be blamed for it: the attacker could keep a feed
// that lists them from ever being used.
func TestStagedFeedSurvivesABurstOfLiveBlocks(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	b := breakerFor(clock)
	since := clock.now()
	for end := since.Add(12 * time.Hour); clock.now().Before(end); clock.add(bucketWidth) {
		for range 100 {
			b.Record(false, "", netip.Prefix{})
		}
	}
	b.RecordStaged("feed/new@staged", netip.Prefix{})
	for end := clock.now().Add(b.Window()); clock.now().Before(end); clock.add(bucketWidth) {
		for i := range 100 {
			b.Record(i < 10, "bindii/behaviour-score", netip.Prefix{})
		}
		if ok, why := b.StagedClean([]string{"feed/new@staged"}, since); !ok {
			t.Fatalf("rejected for one match after %s: %s", clock.now().Sub(since), why)
		}
	}
}

// The judge has to tell what a version adds from what goes on without it.
func TestStagedFeedIsBlamedForItsPartOnly(t *testing.T) {
	for name, c := range map[string]struct {
		live, staged int // of 100 requests
		clean        bool
	}{
		"nothing live":                        {0, 6, false},
		"it tips the balance":                 {3, 5, false},
		"next to nothing on top of much":      {4, 1, true},
		"what is live crosses it by itself":   {10, 5, true},
		"a site that always blocks a little":  {3, 0, true},
		"little on a site that always blocks": {3, 1, true},
	} {
		clock := &fakeClock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
		b := breakerFor(clock)
		record := func(d time.Duration, staged int) (clean bool) {
			clean = true
			for end := clock.now().Add(d); clock.now().Before(end); clock.add(bucketWidth) {
				for i := range 100 {
					b.Record(i < c.live, "live", netip.Prefix{})
					if i >= c.live && i < c.live+staged {
						b.RecordStaged("feed/new@staged", netip.Prefix{})
					}
				}
				ok, _ := b.StagedClean([]string{"feed/new@staged"}, clock.t.Add(-time.Hour))
				clean = clean && ok
			}
			return clean
		}
		record(2*time.Hour, 0) // the usual rate of the site
		if got := record(30*time.Minute, c.staged); got != c.clean {
			t.Errorf("%s: clean = %v, want %v", name, got, c.clean)
		}
	}
}

// A client counts with ten requests in a window at most, whatever it sends, and
// again in the next one. An attacker cannot fill the memory with addresses.
func TestBreakerCountsAClientOnlySoOften(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)}
	b := breakerFor(clock)
	client := netip.MustParsePrefix("203.0.113.9/32")
	count := func(n int, p netip.Prefix) (total, would uint64) {
		before := b.Rates()
		for range n {
			b.Record(true, "s", p)
		}
		after := b.Rates()
		return after.WindowTotal - before.WindowTotal, after.WindowWould - before.WindowWould
	}
	for i, c := range []struct {
		n      int
		client netip.Prefix
		want   uint64
		after  time.Duration
	}{
		{7, client, 7, 0}, {500, client, 3, 0}, {500, client, 0, 5 * time.Minute}, {500, netip.MustParsePrefix("2001:db8::/64"), 10, 0},
		{30, netip.Prefix{}, 30, 0}, {500, client, 10, 6 * time.Minute},
	} {
		clock.add(c.after)
		if total, would := count(c.n, c.client); total != c.want || would != c.want {
			t.Errorf("%d: %d of %d requests count, and %d as stopped, want %d", i, total, c.n, would, c.want)
		}
	}
	for i := range maxClients + 100 {
		b.Record(true, "s", netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)) // #nosec G115 -- three bytes
	}
	if n := len(b.live.seen); n > maxClients {
		t.Errorf("%d clients remembered", n)
	}
}

// Where everybody is stopped, nobody sends a request that counts after the
// first ten. That must not look like too little traffic to judge by. Only it is
// no reason to give up a quiet site for a few attackers.
func TestBreakerTripsWhereEverybodyIsStopped(t *testing.T) {
	for name, c := range map[string]struct {
		visitors, stopped int           // clients
		each              time.Duration // between two requests of one of them
		want              bool
	}{
		"twenty visitors, all stopped":             {0, 20, 10 * time.Second, true},
		"sixty visitors, all stopped":              {0, 60, 10 * time.Second, true},
		"twenty, and one is not":                   {1, 20, 10 * time.Second, true},
		"one attacker while nobody else is there":  {0, 1, 100 * time.Millisecond, false},
		"five attackers while nobody else is":      {0, 5, 500 * time.Millisecond, false},
		"twenty attackers on a quiet site":         {10, 20, 10 * time.Second, false},
		"thirty attackers, and half of the people": {15, 30, 15 * time.Second, false},
	} {
		clock := &fakeClock{t: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)}
		b := NewBreaker(BreakerSettings{Enabled: true, Window: 10 * time.Minute, MaxRate: 0.05, Multiplier: 5, MinRequests: 1000, Cooldown: time.Hour, ScenarioShare: .8}, clock.now)
		run := func(d time.Duration) {
			for end := clock.now().Add(d); clock.now().Before(end) && !b.Tripped(); clock.add(c.each) {
				for i := range c.visitors + c.stopped {
					b.Record(i >= c.visitors, "s", netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 32)) // #nosec G115 -- few
				}
				b.Evaluate(true)
			}
		}
		if run(30 * time.Minute); b.Tripped() != c.want {
			t.Errorf("%s: protection is off: %t (%+v)", name, b.Tripped(), b.Rates())
			continue
		}
		if !c.want {
			continue
		}
		// Switched on again although nothing has changed: the same again.
		b.Resume()
		if run(12 * time.Minute); !b.Tripped() {
			t.Errorf("%s: protection stays on after a resume (%+v)", name, b.Rates())
		}
	}
}
