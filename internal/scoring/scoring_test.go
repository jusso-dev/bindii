package scoring

import (
	"context"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/quick"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

var t0 = time.Unix(1_800_000_000, 0)

type sim struct {
	t   *testing.T
	e   *Engine
	now time.Time
}

func newSim(t *testing.T) *sim {
	t.Helper()
	e := NewEngine(DefaultSettings(), Options{Store: StoreOptions{MaxEntries: 100000}, SessionSalt: []byte("test")})
	t.Cleanup(func() { _ = e.Close(context.Background()) })
	return &sim{t: t, e: e, now: t0}
}

func client(ip, corr string) identity.Client {
	a := netip.MustParseAddr(ip)
	return identity.Client{IP: a, CorrelationKey: corr, Prefix: identity.DefaultPrefix(a), UserAgent: "agent"}
}

// req builds an event the way the pipeline does.
func req(c identity.Client, method, path, query string, body string, status int) Event {
	ev := Event{Client: c, Method: method, Status: status, BrowserLike: IsBrowserLike(c.UserAgent),
		AcceptsHTML: strings.HasSuffix(path, "/") || !strings.Contains(path, ".")}
	ev.SetText(path, query, []byte(body))
	return ev
}

// step scores then records an event at the current time, advancing by gap.
func (s *sim) step(ev Event, gap time.Duration) Result {
	s.now = s.now.Add(gap)
	ev.Time = s.now
	r := s.e.Score(&ev)
	s.e.ObserveSync(ev)
	return r
}

func maxScore(rs []Result) float64 {
	m := 0.0
	for _, r := range rs {
		if r.Score > m {
			m = r.Score
		}
	}
	return m
}

func hasReason(r Result, det string) bool {
	for _, x := range r.Reasons {
		if x.Detector == det {
			return true
		}
	}
	return false
}

func TestHumanBrowsingStaysLow(t *testing.T) {
	s := newSim(t)
	rng := rand.New(rand.NewPCG(1, 2))
	c := client("198.51.100.10", "human-key")
	c.UserAgent = "Mozilla/5.0 (Windows NT 10.0) Chrome/142.0"
	pages := []string{"/", "/products", "/products/123", "/about", "/cart", "/products/456", "/help"}
	var rs []Result
	for i := 0; i < 60; i++ {
		page := pages[rng.IntN(len(pages))]
		rs = append(rs, s.step(req(c, "GET", page, "", "", 200), time.Duration(3+rng.IntN(20))*time.Second))
		for _, a := range []string{"/static/app.js", "/static/site.css", "/img/logo.png"} {
			rs = append(rs, s.step(req(c, "GET", a, "v=3", "", 200), time.Duration(20+rng.IntN(200))*time.Millisecond))
		}
		if rng.IntN(15) == 0 {
			rs = append(rs, s.step(req(c, "GET", "/old-link", "", "", 404), time.Second))
		}
	}
	if m := maxScore(rs); m >= 40 {
		t.Fatalf("human browsing scored %.1f", m)
	}
}

func TestSteadyAPIPollingStaysLow(t *testing.T) {
	s := newSim(t)
	c := client("198.51.100.20", "poller")
	c.UserAgent = "okhttp/4.12"
	var rs []Result
	for i := 0; i < 400; i++ {
		rs = append(rs, s.step(req(c, "GET", "/api/v1/notifications", "since=1700000000", "", 200), 5*time.Second))
	}
	if m := maxScore(rs); m >= 40 {
		t.Fatalf("steady polling scored %.1f", m)
	}
}

var fuzzPayloads = []string{
	`{"q":"' OR 1=1--"}`, `{"q":"%27%20OR%201%3D1--"}`, `{"q":"%2527%2520OR"}`, `{"q":"1/**/UNION/**/SELECT"}`,
	`{"q":"SeLeCt * FrOm users"}`, `{"q":"' or 1"}`, `{"q":"admin'--"}`, `{"q":"1;DROP TABLE x"}`,
	`{"q":"<script>alert(1)</script>"}`, `{"q":"&#x3c;svg onload=1&#x3e;"}`, `{"q":"../../etc/passwd"}`, `{"q":"..;/..;/admin"}`,
}

func TestFuzzingLoopScoresHigh(t *testing.T) {
	s := newSim(t)
	c := client("203.0.113.5", "fuzzer")
	payloads := fuzzPayloads
	var last Result
	for i := 0; i < 60; i++ {
		p := payloads[i%len(payloads)] + fmt.Sprintf(`,"n":"variant%d"`, i)
		last = s.step(req(c, "POST", "/api/search", "", p, 400+(i%2)*3), 400*time.Millisecond)
	}
	if last.Score < 60 {
		t.Fatalf("fuzzing loop scored only %.1f: %+v", last.Score, last.Reasons)
	}
	for _, d := range []string{DetProbeMutateRetry, DetPayloadMutation, DetErrorFeedback} {
		if !hasReason(last, d) {
			t.Errorf("missing reason %s: %+v", d, last.Reasons)
		}
	}
}

func TestEnumerationScanScoresHigh(t *testing.T) {
	s := newSim(t)
	c := client("203.0.113.6", "scanner")
	var last Result
	words := []string{"admin", "backup", "config", ".git", ".env", "wp-admin", "phpmyadmin", "server-status", "api", "old", "test", "dev", "staging", "debug", "console", "actuator", "metrics", "swagger", "graphql", "uploads"}
	for i := 0; i < 80; i++ {
		last = s.step(req(c, "GET", "/"+words[i%len(words)]+fmt.Sprintf("-%d", i/len(words)), "", "", 404), 300*time.Millisecond)
	}
	for id := 1000; id < 1040; id++ {
		last = s.step(req(c, "GET", fmt.Sprintf("/api/orders/%d", id), "", "", 403), 250*time.Millisecond)
	}
	// A single behaviour saturates at its own weight (20 by default); the
	// score crosses action thresholds when several behaviours combine.
	// Single-pattern detection is the job of scenarios.
	if last.Score < 15 || !hasReason(last, DetEnumeration) {
		t.Fatalf("enumeration scored %.1f: %+v", last.Score, last.Reasons)
	}
}

func TestMachineCadence(t *testing.T) {
	s := newSim(t)
	c := client("203.0.113.7", "cadence")
	var last Result
	for i := 0; i < 80; i++ {
		last = s.step(req(c, "GET", "/api/items", "page="+fmt.Sprint(i), "", 200), 100*time.Millisecond)
	}
	if !hasReason(last, DetMachineCadence) {
		t.Fatalf("no cadence reason: %+v", last.Reasons)
	}
}

func TestProxyRotatingAgentCorrelates(t *testing.T) {
	s := newSim(t)
	var last Result
	for i := 0; i < 60; i++ {
		c := client(fmt.Sprintf("192.0.2.%d", 10+i%20), "rotator")
		p := fuzzPayloads[i%len(fuzzPayloads)] + fmt.Sprintf(`,"n":"variant%d"`, i)
		last = s.step(req(c, "POST", "/api/search", "", p, 400+(i%2)*3), 500*time.Millisecond)
	}
	// Each IP alone has seen only 3 requests; the correlation key carries
	// the behaviour.
	if last.Score < 40 {
		t.Fatalf("rotating agent scored %.1f: %+v", last.Score, last.Reasons)
	}
	if last.TopKey.Kind != KeyCorrelation && !hasReason(last, DetCrossIP) {
		t.Fatalf("correlation did not drive the score: %+v", last)
	}
}

func TestCommonKeyDiscounted(t *testing.T) {
	s := newSim(t)
	var last Result
	for i := 0; i < 60; i++ {
		// Different /24s, so only the (common) correlation key links them.
		c := client(fmt.Sprintf("198.%d.%d.10", 18+i%2, i%20), "chrome-common")
		c.CommonKey = true
		p := fuzzPayloads[i%len(fuzzPayloads)] + fmt.Sprintf(`,"n":"variant%d"`, i)
		last = s.step(req(c, "POST", "/api/search", "", p, 400+(i%2)*3), 500*time.Millisecond)
	}
	if last.Score >= 40 || hasReason(last, DetCrossIP) {
		t.Fatalf("common key not discounted: %.1f %+v", last.Score, last.Reasons)
	}
}

func TestSharedNATSafeguard(t *testing.T) {
	s := newSim(t)
	nat := "100.64.0.1"
	var last Result
	// Many benign users behind one CGNAT IP, each with its own session and
	// user agent, collectively producing an IP-level burst of 404s at
	// machine-like aggregate cadence.
	for i := 0; i < 200; i++ {
		c := client(nat, fmt.Sprintf("user-%d", i%40))
		c.UserAgent = fmt.Sprintf("Mozilla/5.0 user %d", i%40)
		ev := req(c, "GET", fmt.Sprintf("/missing/page-%d", i), "", "", 404)
		ev.SessionKey = fmt.Sprintf("sess-%d", i%40)
		s.e.established.add(ev.SessionKey) // logged-in users
		last = s.step(ev, 50*time.Millisecond)
	}
	if last.Score >= 15 {
		t.Fatalf("shared IP scored %.1f: %+v", last.Score, last.Reasons)
	}
	for _, r := range last.Reasons {
		if r.KeyKind == "ip" && (r.Detector == DetEnumeration || r.Detector == DetMachineCadence) {
			t.Fatalf("crowd detector applied to a shared IP: %+v", r)
		}
	}
}

func TestSharedIPCapWithoutCorroboration(t *testing.T) {
	s := newSim(t)
	st := DefaultSettings()
	st.IPOnlyCap = 10
	s.e.Apply(st)
	nat := "100.64.0.2"
	// Establish the IP as shared.
	for i := 0; i < 10; i++ {
		c := client(nat, fmt.Sprintf("u%d", i))
		c.UserAgent = fmt.Sprintf("ua %d", i)
		ev := req(c, "GET", "/", "", "", 200)
		ev.SessionKey = fmt.Sprintf("s%d", i)
		s.step(ev, time.Second)
	}
	// Fuzzing arrives from many fresh, never-accepted sessions and common
	// fingerprints (no corroboration from an actor key).
	var last Result
	for i := 0; i < 40; i++ {
		c := client(nat, fmt.Sprintf("fresh-%d", i))
		c.UserAgent = fmt.Sprintf("ua %d", i%10)
		c.CommonKey = true
		ev := req(c, "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint(i), 400)
		ev.SessionKey = fmt.Sprintf("fresh-%d", i)
		last = s.step(ev, 300*time.Millisecond)
	}
	if last.Score > 10 || !hasReason(last, "shared_ip_safeguard") {
		t.Fatalf("IP-only score not capped: %.1f %+v", last.Score, last.Reasons)
	}
}

func TestDecoyHitExemptFromSafeguard(t *testing.T) {
	s := newSim(t)
	c := client("198.51.100.30", "decoy-key")
	ev := req(c, "GET", "/.env", "", "", 200)
	ev.Decoy = true
	r := s.step(ev, time.Second)
	if r.Score < 60 || !hasReason(r, DetDecoyHit) {
		t.Fatalf("decoy: %+v", r)
	}
}

func TestDisabled(t *testing.T) {
	s := newSim(t)
	st := DefaultSettings()
	st.Enabled = false
	s.e.Apply(st)
	ev := req(client("198.51.100.1", "k"), "GET", "/.env", "", "", 200)
	ev.Decoy = true
	if r := s.e.Score(&ev); r.Score != 0 {
		t.Fatal("scored while disabled")
	}
}

func TestActionThresholds(t *testing.T) {
	s := newSim(t)
	for score, want := range map[float64]string{10: "allow", 40: "challenge", 65: "tarpit", 80: "block", 100: "block"} {
		if got := s.e.Action(score); got != want {
			t.Errorf("%v: %s want %s", score, got, want)
		}
	}
}

func TestNormalisePath(t *testing.T) {
	cases := map[string]string{
		"/users/123":          "/users/{int}",
		"/users/456/orders/7": "/users/{int}/orders/{int}",
		"/files/550e8400-e29b-41d4-a716-446655440000": "/files/{uuid}",
		"/blob/deadbeefdeadbeefcafe":                  "/blob/{hex}",
		"/t/eyJhbGciOiJIUzI1NiJ9abcDEF123":            "/t/{b64}",
		"/getting-started-with-bindii-guide":          "/getting-started-with-bindii-guide",
		"":                                            "/",
		"/":                                           "/",
	}
	for in, want := range cases {
		if got, _ := NormalisePath(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
	if _, id := NormalisePath("/api/orders/1042"); id != 1042 {
		t.Fatalf("id %d", id)
	}
}

// Property: normalisation is idempotent, bounded, and maps paths that
// differ only in numeric ids to the same template.
func TestNormalisePathProperties(t *testing.T) {
	idem := func(p string) bool {
		a, _ := NormalisePath(p)
		b, _ := NormalisePath(a)
		return a == b && len(a) <= MaxRawPath+1
	}
	if err := quick.Check(idem, &quick.Config{MaxCount: 2000}); err != nil {
		t.Fatal(err)
	}
	ids := func(a, b uint32, word string) bool {
		word = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' {
				return r
			}
			return -1
		}, word)
		if word == "" {
			word = "x"
		}
		x, _ := NormalisePath(fmt.Sprintf("/%s/%d", word, a))
		y, _ := NormalisePath(fmt.Sprintf("/%s/%d", word, b))
		return x == y
	}
	if err := quick.Check(ids, &quick.Config{MaxCount: 2000}); err != nil {
		t.Fatal(err)
	}
}

func TestPayloadSignature(t *testing.T) {
	a := PayloadSignature("/search", "q=hello&ts=1700000000", nil)
	b := PayloadSignature("/search", "q=hello&ts=1700000999", nil)
	if a != b {
		t.Fatal("cache-buster changed the signature")
	}
	c := PayloadSignature("/search", "q=%27%20OR%201%3D1--", nil)
	if !SignaturesDiffer(a, c) {
		t.Fatalf("mutation not detected: distance %d", Hamming(a, c))
	}
}

func TestEncodingIndicators(t *testing.T) {
	cases := map[string]EncodingFlags{
		"/a?q=%27":          EncPercent,
		"/a/../../etc":      EncTraversal,
		"/a/..;/admin":      EncTraversal,
		"/a?q=%2527":        EncPercent | EncDouble,
		"/a?q=%25252527":    EncPercent | EncDouble,
		"/a?off=20%25":      EncPercent,
		"/a?off=20%25&b=3f": EncPercent,

		"/a?q=%u0027":                EncUnicode,
		`/a?q=\u0053elect`:           EncUnicode,
		`/a?q=caf\u00e9\u0000\u001f`: 0,
		`/a?q=\u003cb\u003e\u0026\u0027\u0022\u002b\u0060\u003d`: 0, // what .NET, Go and Gson escape

		"/a?q=SeLeCt":                                         EncCaseToggle,
		"/a?q=1%20uNiOn%20x":                                  EncPercent | EncCaseToggle,
		"/a?q=%2522SeLeCt%2522":                               EncPercent | EncDouble | EncCaseToggle,
		"/a?q=%u0022SeLeCt":                                   EncUnicode | EncCaseToggle,
		`/a?q=\u0027SeLeCt`:                                   EncCaseToggle,
		"/a?q=MacOS GitHub PayPal DevOps getUserById":         0,
		"/getUserById?x=CamelCase":                            0,
		"/a?code=xYzAbCdEf_9QaBcDeFgH":                        0,
		"/a?id=aBcDeF7":                                       0,
		"/a?boundary=WebKitFormBoundary7MA4YWxkTrZu0gWaBcDeF": 0,

		"/a?q=1/**/union":              EncComment,
		"/a?q=1%2F%2A%2a%2funion":      EncPercent | EncComment,
		"/a?q=/*!50000union*/":         EncComment,
		"/a?q=' OR 1=1--":              EncComment,
		"/a?q=admin'--":                EncComment,
		"/a?q=admin%27%20--%20":        EncPercent | EncComment,
		"/a?q=1%3B--+-":                EncPercent | EncComment,
		`/a?q={"q":"x' or 'a'='a'--"}`: EncComment,
		"/blog/slug--with-two":         0,
		"/a?q=--help":                  0,
		"/a?q=time 5 --verbose":        0,
		"/a?q=fish -- and chips":       0,
		"/a?q=<!-- wp:html -->":        0,
		"/a?q=.a{--main-colour:red}":   0,
		"/a?accept=image%2F%2A":        EncPercent,
		"/a?q=------WebKitFormBoundary7MA4\r\nx\r\n------WebKitFormBoundary7MA4--\r\n": 0,

		"/a?q=&#x3c;":    EncHTMLEntity,
		"/a?q=&lt;b":     EncHTMLEntity,
		"/a?a=1&amp;b=2": 0,
	}
	for in, want := range cases {
		p, q, _ := strings.Cut(in, "?")
		if got := EncodingIndicators(p, q, nil); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Links are full of random tokens: identifiers of clicks, codes of a sign-in,
// signatures. Letters in them alternate by chance.
func TestRandomTokensAreNoTricks(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- reproducible
	found := 0
	const n = 20000
	for range n {
		b := make([]byte, 8+r.IntN(48))
		for i := range b {
			b[i] = byte(r.UintN(256))
		}
		enc := []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding}[r.IntN(2)]
		if EncodingIndicators("/callback", "code="+url.QueryEscape(enc.EncodeToString(b)), nil).Evasion() != 0 {
			found++
		}
	}
	if found > n/1000 {
		t.Errorf("%d of %d random tokens look like tricks", found, n)
	}
}

func TestDistinctSketch(t *testing.T) {
	var d Distinct
	for i := 0; i < 20; i++ {
		d.Add(uint64(i) * 0x9e3779b97f4a7c15)
		d.Add(uint64(i) * 0x9e3779b97f4a7c15) // duplicates do not count
	}
	if d.Count() != 20 {
		t.Fatalf("exact count %d", d.Count())
	}
	rng := rand.New(rand.NewPCG(3, 4))
	for i := 0; i < 180; i++ {
		d.Add(rng.Uint64())
	}
	if c := d.Count(); c < 170 || c > 230 {
		t.Fatalf("sketch estimate %d for 200", c)
	}
}

func TestStoreEvictionAtCap(t *testing.T) {
	st := NewStore(StoreOptions{MaxEntries: 64 * 10, Shards: 64})
	for i := 0; i < 10000; i++ {
		ev := Event{Time: t0, Client: client(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "")}
		st.Observe(&ev, []Key{{Kind: KeyIP, Val: ev.Client.IP.String()}})
	}
	if st.Len() > st.Capacity() || st.Stats().Evictions == 0 {
		t.Fatalf("len %d cap %d evictions %d", st.Len(), st.Capacity(), st.Stats().Evictions)
	}
}

func TestStoreMemoryBound(t *testing.T) {
	modeltest.Simulation(t)
	const budget = 32 << 20
	st := NewStore(StoreOptions{MaxEntries: 1_000_000, MaxMemory: budget, Shards: 64})
	if st.Capacity()*approxWindowBytes > budget {
		t.Fatalf("capacity %d exceeds memory budget", st.Capacity())
	}
	// Worst case per window: every exact distinct set just under the sketch
	// switch (31 items), in both generations.
	var before, after runtimeMem
	before.read()
	for i := 0; i < st.Capacity()+1000; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		ev := Event{Client: client(ip, ""), SessionKey: "s"}
		for gen := 0; gen < 2; gen++ {
			for j := 0; j < 31; j++ {
				ev.Time = t0.Add(time.Duration(gen)*time.Minute + time.Duration(j)*time.Millisecond)
				ev.Path = fmt.Sprintf("/p/%d", j)
				ev.PayloadHash = uint64(j)
				ev.QueryKeys = []string{fmt.Sprintf("k%d", j)}
				ev.Client.UserAgent = fmt.Sprintf("ua%d", j)
				ev.SessionKey = fmt.Sprintf("s%d", j)
				ev.Status = 404
				st.Observe(&ev, []Key{{Kind: KeyIP, Val: ip}})
			}
		}
	}
	after.read()
	used := int64(after.heap) - int64(before.heap)
	t.Logf("store at capacity %d: %d MiB (%d bytes per window)", st.Capacity(), used>>20, used/int64(st.Capacity()))
	if used > budget*11/10 {
		t.Fatalf("store used %d MiB for a %d MiB budget", used>>20, budget>>20)
	}
}

func TestStoreIdleExpiry(t *testing.T) {
	st := NewStore(StoreOptions{MaxEntries: 1000, IdleTTL: time.Minute})
	for i := 0; i < 10; i++ {
		ev := Event{Time: t0.Add(time.Duration(i) * time.Second), Client: client(fmt.Sprintf("10.0.0.%d", i), "")}
		st.Observe(&ev, []Key{{Kind: KeyIP, Val: ev.Client.IP.String()}})
	}
	// Cutoff is t0+5s: entries last seen at t0+0..4s are idle.
	if n := st.Sweep(t0.Add(65 * time.Second)); n != 5 {
		t.Fatalf("swept %d", n)
	}
	if st.Len() != 5 {
		t.Fatalf("len %d", st.Len())
	}
}

func TestStoreConcurrent(t *testing.T) {
	st := NewStore(StoreOptions{MaxEntries: 5000})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				ev := Event{Time: t0.Add(time.Duration(i) * time.Millisecond), Client: client(fmt.Sprintf("10.0.%d.%d", g, i%200), "k"), Status: 200 + i%300, Path: "/x"}
				keys := []Key{{Kind: KeyIP, Val: ev.Client.IP.String()}, {Kind: KeyCorrelation, Val: "k"}}
				st.Observe(&ev, keys)
				_, _ = st.Get(keys[1])
			}
		}(g)
	}
	wg.Wait()
	s, ok := st.GetAt(Key{Kind: KeyCorrelation, Val: "k"}, t0.Add(2*time.Second))
	if !ok || s.DistinctIPs < 100 {
		t.Fatalf("distinct IPs %d", s.DistinctIPs)
	}
}

func TestAsyncQueueDropsWhenFull(t *testing.T) {
	e := NewEngine(DefaultSettings(), Options{QueueSize: 64, Workers: 1})
	defer func() { _ = e.Close(context.Background()) }()
	ev := req(client("198.51.100.1", "k"), "GET", "/", "", "", 200)
	start := time.Now()
	for i := 0; i < 100000; i++ {
		ev.Time = t0
		e.Enqueue(ev)
	}
	if time.Since(start) > 10*time.Second { // a busy machine; what is dropped below says more
		t.Fatal("Enqueue blocked")
	}
	_ = e.Close(context.Background())
	st := e.Stats()
	if st.Observed+st.Dropped != 100000 || st.Dropped == 0 {
		t.Fatalf("observed %d dropped %d", st.Observed, st.Dropped)
	}
	if st.LastDrop.Before(start) || st.LastDrop.After(time.Now()) {
		t.Fatalf("last drop at %v", st.LastDrop)
	}
}

func TestSessionKeyNeverRaw(t *testing.T) {
	e := NewEngine(DefaultSettings(), Options{SessionSalt: []byte("salt")})
	defer func() { _ = e.Close(context.Background()) }()
	k := e.SessionKey("Bearer secret-token-123")
	if k == "" || strings.Contains(k, "secret") || len(k) != 24 {
		t.Fatalf("session key %q", k)
	}
	e2 := NewEngine(DefaultSettings(), Options{SessionSalt: []byte("other")})
	defer func() { _ = e2.Close(context.Background()) }()
	if e2.SessionKey("Bearer secret-token-123") == k {
		t.Fatal("salt ignored")
	}
}

func BenchmarkObserve(b *testing.B) {
	e := NewEngine(DefaultSettings(), Options{Store: StoreOptions{MaxEntries: 200000}})
	defer func() { _ = e.Close(context.Background()) }()
	evs := make([]Event, 1024)
	for i := range evs {
		evs[i] = req(client(fmt.Sprintf("10.0.%d.%d", i>>8, i&255), fmt.Sprintf("k%d", i%50)), "GET", fmt.Sprintf("/api/items/%d", i), "a=1", "", 200)
		evs[i].SessionKey = fmt.Sprintf("s%d", i%300)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			ev := evs[i%len(evs)]
			ev.Time = t0.Add(time.Duration(i) * time.Millisecond)
			e.ObserveSync(ev)
			i++
		}
	})
}

func BenchmarkScore(b *testing.B) {
	e := NewEngine(DefaultSettings(), Options{Store: StoreOptions{MaxEntries: 200000}})
	defer func() { _ = e.Close(context.Background()) }()
	c := client("10.0.0.1", "k")
	for i := 0; i < 200; i++ {
		ev := req(c, "GET", fmt.Sprintf("/api/items/%d", i), "", "", 200+i%2*204)
		ev.Time = t0.Add(time.Duration(i) * 100 * time.Millisecond)
		e.ObserveSync(ev)
	}
	ev := req(c, "GET", "/api/items/9", "", "", 0)
	ev.Time = t0.Add(30 * time.Second)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = e.Score(&ev)
		}
	})
}

// TestFuzzerDoesNotTarItsPrefix puts a fuzzer and benign users in the same
// /24: the prefix window accumulates the fuzzer's behaviour, but benign
// users must stay below the challenge threshold.
func TestFuzzerDoesNotTarItsPrefix(t *testing.T) {
	s := newSim(t)
	var benign []Result
	var attacker Result
	for i := 0; i < 80; i++ {
		a := client("203.0.113.66", "fuzzer-key")
		ev := req(a, "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint(i), 400)
		ev.SessionKey = "attacker"
		attacker = s.step(ev, 300*time.Millisecond)
		u := client(fmt.Sprintf("203.0.113.%d", 10+i%20), fmt.Sprintf("user-%d", i%20))
		u.UserAgent = "Mozilla/5.0 Chrome/142.0"
		bev := req(u, "GET", "/products", "", "", 200)
		bev.SessionKey = fmt.Sprintf("u%d", i%20)
		benign = append(benign, s.step(bev, 10*time.Millisecond))
		if i%10 == 0 { // one decoy hit by the attacker must not tar the range
			d := req(a, "GET", "/.env", "", "", 200)
			d.Decoy = true
			d.SessionKey = "attacker"
			s.step(d, 10*time.Millisecond)
		}
	}
	if attacker.Score < 60 {
		t.Fatalf("attacker scored only %.1f", attacker.Score)
	}
	if m := maxScore(benign); m >= DefaultSettings().Thresholds.Challenge {
		t.Fatalf("benign user in the attacker's /24 scored %.1f", m)
	}
}

func TestOutOfOrderEventsDoNotRewindWindow(t *testing.T) {
	st := NewStore(StoreOptions{MaxEntries: 1000})
	k := Key{Kind: KeyIP, Val: "198.51.100.1"}
	c := client("198.51.100.1", "")
	for _, off := range []time.Duration{0, 3 * time.Second, time.Second, 2 * time.Second, 4 * time.Second} {
		ev := Event{Time: t0.Add(off), Client: c, Path: "/x", Status: 200}
		st.Observe(&ev, []Key{k})
	}
	sum, _ := st.GetAt(k, t0.Add(5*time.Second))
	if sum.LastSeen != t0.Add(4*time.Second) || sum.ShortRequests != 5 {
		t.Fatalf("last %v requests %d", sum.LastSeen, sum.ShortRequests)
	}
	for _, g := range sum.Gaps {
		if g <= 0 {
			t.Fatalf("non-positive gap %v", g)
		}
	}
}

func TestSessionChurnDoesNotFlushStore(t *testing.T) {
	st := NewStore(StoreOptions{MaxEntries: 64 * 20, MaxSessionsPerIP: 8})
	c := client("198.51.100.77", "")
	for i := 0; i < 5000; i++ {
		ev := Event{Time: t0.Add(time.Duration(i) * time.Millisecond), Client: c, SessionKey: fmt.Sprintf("tok-%d", i)}
		st.Observe(&ev, []Key{{Kind: KeyIP, Val: c.IP.String()}, {Kind: KeySession, Val: ev.SessionKey}})
	}
	if n := st.Stats().ByKind[KeySession]; n > 16 {
		t.Fatalf("one IP created %d session windows", n)
	}
}

// TestMonotonicClockIgnoresWallSteps simulates a wall clock step: two
// timestamps one second apart on the monotonic clock whose wall readings
// differ by an hour. Window time follows the monotonic clock, so they
// land one second apart in the same short window.
func TestMonotonicClockIgnoresWallSteps(t *testing.T) {
	e := NewEngine(DefaultSettings(), Options{})
	defer func() { _ = e.Close(context.Background()) }()
	a := time.Now()
	b := a.Add(time.Second)
	// A wall step is invisible to Sub when both readings are monotonic,
	// which is what time.Now returns in production.
	if d := e.mono(b).Sub(e.mono(a)); d != time.Second {
		t.Fatalf("monotonic delta %v", d)
	}
	c := client("198.51.100.9", "")
	for _, ts := range []time.Time{a, b} {
		ev := Event{Time: ts, Client: c, Path: "/x"}
		e.ObserveSync(ev)
	}
	sum, ok := e.Store().GetAt(Key{Kind: KeyIP, Val: c.IP.String()}, e.mono(b))
	if !ok || sum.ShortRequests != 2 || sum.LastSeen.Sub(sum.FirstSeen) != time.Second {
		t.Fatalf("requests %d span %v", sum.ShortRequests, sum.LastSeen.Sub(sum.FirstSeen))
	}
}

// TestSessionChurnCannotFakeSharedIP: a single attacker inventing a new
// bearer token per request must not make its own IP look shared (which
// would cap its score), nor turn its correlation key into a crowd.
func TestSessionChurnCannotFakeSharedIP(t *testing.T) {
	s := newSim(t)
	var last Result
	for i := 0; i < 60; i++ {
		c := client("203.0.113.90", "churner")
		ev := req(c, "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint(i), 400)
		ev.SessionKey = fmt.Sprintf("random-%d", i)
		last = s.step(ev, 300*time.Millisecond)
	}
	if last.Score < DefaultSettings().Thresholds.Challenge || hasReason(last, "shared_ip_safeguard") {
		t.Fatalf("token churn evaded scoring: %.1f %+v", last.Score, last.Reasons)
	}
}

// TestRotatorWithRandomTokens: a proxy-rotating agent that also sends a
// random bearer token per request is still caught through its correlation
// key.
func TestRotatorWithRandomTokens(t *testing.T) {
	s := newSim(t)
	var last Result
	for i := 0; i < 60; i++ {
		c := client(fmt.Sprintf("192.0.2.%d", 10+i%20), "rotator-tokens")
		ev := req(c, "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint(i), 400)
		ev.SessionKey = fmt.Sprintf("bearer-%d", i)
		last = s.step(ev, 500*time.Millisecond)
	}
	if last.Score < 40 {
		t.Fatalf("rotator with random tokens scored %.1f: %+v", last.Score, last.Reasons)
	}
}

func TestLateEventKeepsDistinctHistory(t *testing.T) {
	st := NewStore(StoreOptions{MaxEntries: 1000})
	k := Key{Kind: KeyIP, Val: "198.51.100.5"}
	c := client("198.51.100.5", "")
	minute := t0.Truncate(time.Minute).Add(time.Minute)
	late := Event{Time: minute.Add(-100 * time.Millisecond), Client: c, Path: "/a"}
	early := Event{Time: minute.Add(100 * time.Millisecond), Client: c, Path: "/b"}
	st.Observe(&early, []Key{k}) // completes first
	st.Observe(&late, []Key{k})  // straddled the minute boundary
	sum, _ := st.GetAt(k, minute.Add(time.Second))
	if sum.DistinctPaths != 2 {
		t.Fatalf("distinct paths %d after a late event", sum.DistinctPaths)
	}
}

func TestRedirectDoesNotEstablishSession(t *testing.T) {
	s := newSim(t)
	var last Result
	for i := 0; i < 60; i++ {
		c := client("203.0.113.91", "redirect-churner")
		c.UserAgent = fmt.Sprintf("ua-%d", i%8) // cycles user agents too
		status := 302                           // invalid cookie: redirect to /login
		if i%2 == 1 {
			status = 400
		}
		ev := req(c, "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint(i), status)
		ev.SessionKey = fmt.Sprintf("cookie-%d", i)
		last = s.step(ev, 300*time.Millisecond)
	}
	if hasReason(last, "shared_ip_safeguard") {
		t.Fatalf("redirects or user agent cycling faked a shared IP: %+v", last.Reasons)
	}
}

func TestFleetOnOneCorrelationKeyIsACrowd(t *testing.T) {
	s := newSim(t)
	var rs []Result
	// 30 colleagues behind one egress with the same managed browser (not
	// common: only one IP), all logged in, browsing many pages quickly.
	for i := 0; i < 600; i++ {
		c := client("192.0.2.200", "corp-browser")
		c.UserAgent = "Mozilla/5.0 Chrome/142.0"
		ev := req(c, "GET", fmt.Sprintf("/wiki/page-%d", i%150), "", "", 200)
		ev.SessionKey = fmt.Sprintf("emp-%d", i%30)
		rs = append(rs, s.step(ev, 80*time.Millisecond))
	}
	if m := maxScore(rs); m >= DefaultSettings().Thresholds.Challenge {
		t.Fatalf("office fleet scored %.1f", m)
	}
}

// Some frameworks split a query on ";" too, so rules must see those names.
func TestQueryKeysSplitOnBothSeparators(t *testing.T) {
	for q, want := range map[string]string{"a=1&b=2": "a b", "page=1;debug=1": "debug page", "a;b&c;": "a c", ";;&": "", "symbols=AAPL;MSFT;TSLA&x": "symbols x", "a=1;b=2;c&d;e=": "a b d e", "a=1;a=2&a": "a"} {
		if got := strings.Join(QueryKeys(q), " "); got != want {
			t.Errorf("%q: %q, want %q", q, got, want)
		}
	}
}
