package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"hash/maphash"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// uaFamilies matches user agent families in priority order (Edge and Opera
// carry "Chrome" tokens, Chrome carries "Safari").
var uaFamilies = []struct {
	name string
	re   *regexp.Regexp
}{
	{"edge", regexp.MustCompile(`Edg(?:e|A|iOS)?/(\d+)`)},
	{"opera", regexp.MustCompile(`OPR/(\d+)`)},
	{"samsung", regexp.MustCompile(`SamsungBrowser/(\d+)`)},
	{"firefox", regexp.MustCompile(`(?:Firefox|FxiOS)/(\d+)`)},
	{"chrome", regexp.MustCompile(`(?:Chrome|CriOS)/(\d+)`)},
	{"safari", regexp.MustCompile(`Version/(\d+)[^ ]* (?:Mobile/\S+ )?Safari/`)},
	{"curl", regexp.MustCompile(`^curl/(\d+)`)},
	{"wget", regexp.MustCompile(`^Wget/(\d+)`)},
	{"python-requests", regexp.MustCompile(`python-requests/(\d+)`)},
	{"python-httpx", regexp.MustCompile(`python-httpx/(\d+)`)},
	{"aiohttp", regexp.MustCompile(`aiohttp/(\d+)`)},
	{"go-http-client", regexp.MustCompile(`Go-http-client/(\d+)`)},
	{"okhttp", regexp.MustCompile(`okhttp/(\d+)`)},
	{"node", regexp.MustCompile(`(?:node-fetch|undici|axios)/(\d+)`)},
	{"java", regexp.MustCompile(`Java/(\d+)`)},
}

// NormaliseUserAgent maps a User-Agent to "family/major", for example
// "chrome/142", to reduce noise from minor versions. Unknown agents map to
// their first product token, lower-cased, or "" when empty.
func NormaliseUserAgent(ua string) string {
	ua = truncate(ua, MaxUserAgent)
	if ua == "" {
		return ""
	}
	for _, f := range uaFamilies {
		if m := f.re.FindStringSubmatch(ua); m != nil {
			return f.name + "/" + m[1]
		}
	}
	tok, _, _ := strings.Cut(ua, " ")
	name, ver, _ := strings.Cut(tok, "/")
	major, _, _ := strings.Cut(ver, ".")
	out := strings.ToLower(name)
	if major != "" {
		out += "/" + major
	}
	return truncate(out, 64)
}

// normaliseLanguage keeps the primary language tags of Accept-Language,
// lower-cased and without quality values.
func normaliseLanguage(al string) string {
	al = truncate(al, 128)
	var out []string
	for _, part := range strings.Split(al, ",") {
		tag, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		if tag = strings.ToLower(strings.TrimSpace(tag)); tag != "" && len(out) < 4 {
			out = append(out, tag)
		}
	}
	return strings.Join(out, ",")
}

// Correlator computes salted correlation keys and tracks how many distinct
// IPs share each key.
type Correlator struct {
	mu        sync.Mutex
	secret    []byte // per-deployment secret; replicas sharing it agree on keys
	salt      []byte
	saltDay   int64
	rotation  time.Duration
	now       func() time.Time
	threshold int
	window    time.Duration
	tracker   *distinctTracker
}

// NewCorrelator returns a correlator that rotates its salt every rotation
// period and marks keys common after more than threshold distinct IPs in
// window. The salt for each period is HMAC-SHA256(secret, period), so every
// replica of a deployment that shares secret produces the same keys, and
// keys survive restarts within a period. A nil secret uses a random one
// (keys then differ per process).
func NewCorrelator(secret []byte, rotation time.Duration, threshold int, window time.Duration, maxKeys int) *Correlator {
	if rotation <= 0 {
		rotation = 24 * time.Hour
	}
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	return &Correlator{
		secret:    append([]byte(nil), secret...),
		rotation:  rotation,
		now:       time.Now,
		threshold: threshold,
		window:    window,
		tracker:   newDistinctTracker(maxKeys),
	}
}

// Key returns hex(HMAC-SHA256(salt, JA4|H2|HeaderFP|UA family|language))[:16].
// The key deliberately excludes the IP so one actor rotating IPs groups
// together. The salt is derived from the deployment secret and the current
// period, so keys cannot be compared across deployments or periods.
func (c *Correlator) Key(ja4, h2, headerFP, uaFamily, lang string) string {
	salt := c.currentSalt()
	m := hmac.New(sha256.New, salt)
	for _, s := range []string{ja4, h2, headerFP, uaFamily, lang} {
		m.Write([]byte(s))
		m.Write([]byte{'|'})
	}
	return hex.EncodeToString(m.Sum(nil)[:8])
}

func (c *Correlator) currentSalt() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	period := c.now().UnixNano() / int64(c.rotation)
	if c.salt == nil || period != c.saltDay {
		m := hmac.New(sha256.New, c.secret)
		m.Write([]byte("bindii-correlation-salt|"))
		m.Write([]byte(strconv.FormatInt(period, 10)))
		rotated := c.salt != nil
		c.salt, c.saltDay = m.Sum(nil), period
		if rotated {
			c.tracker.rotate()
		}
	}
	return c.salt
}

// Observe records ip against key and reports whether the key is common.
// fingerprint identifies the unsalted inputs so popularity carries across
// salt rotations: a popular browser stays common the moment keys change.
func (c *Correlator) Observe(key string, ip netip.Addr) bool {
	if key == "" || !ip.IsValid() {
		return false
	}
	return c.tracker.observe(key, ip, c.now(), c.window) > c.threshold && c.threshold > 0
}

// ObserveInputs is like Observe but also carries the common flag across
// salt rotations using an unsalted, process-local hash of the inputs.
func (c *Correlator) ObserveInputs(key string, inputs string, ip netip.Addr) bool {
	common := c.Observe(key, ip)
	if key == "" || !ip.IsValid() || c.threshold <= 0 {
		return false // the addresses are counted all the same (see Addresses)
	}
	return c.tracker.stickyCommon(inputs, common)
}

// Common reports whether the key is common now.
func (c *Correlator) Common(key string) bool {
	return key != "" && c.threshold > 0 && c.Addresses(key) > c.threshold
}

// Addresses returns how many addresses had the key within the window, with
// those of one public IPv6 /64 counted as one.
func (c *Correlator) Addresses(key string) int {
	return c.tracker.count(key, c.now().Add(-c.window))
}

// distinctTracker counts distinct IPs per key within a sliding window,
// bounded in both keys and IPs per key.
type distinctTracker struct {
	mu      sync.Mutex
	maxKeys int
	keys    map[string]*ipSet
	seed    maphash.Seed
	// common holds hashed inputs that were common in the current or the
	// previous salt period, so the flag survives a rotation.
	common, prevCommon map[uint64]struct{}
}

type ipSet struct {
	seen      map[uint64]int64 // hashed IP (or IPv6 /64) -> last seen unix nanos
	lastUsed  int64
	lastPrune int64
}

// maxIPsPerKey bounds memory per key; counts saturate here, which is far
// above any useful "common" threshold.
const maxIPsPerKey = 1024

func newDistinctTracker(maxKeys int) *distinctTracker {
	if maxKeys <= 0 {
		maxKeys = 100000
	}
	return &distinctTracker{maxKeys: maxKeys, keys: map[string]*ipSet{}, seed: maphash.MakeSeed(),
		common: map[uint64]struct{}{}, prevCommon: map[uint64]struct{}{}}
}

// rotate starts a new salt period: per-key IP sets restart, and the set of
// common inputs moves to prevCommon so popular fingerprints stay common.
func (t *distinctTracker) rotate() {
	t.mu.Lock()
	t.keys = map[string]*ipSet{}
	t.prevCommon, t.common = t.common, map[uint64]struct{}{}
	t.mu.Unlock()
}

func (t *distinctTracker) stickyCommon(inputs string, common bool) bool {
	h := maphash.String(t.seed, inputs)
	t.mu.Lock()
	defer t.mu.Unlock()
	if common {
		if len(t.common) < t.maxKeys {
			t.common[h] = struct{}{}
		}
		return true
	}
	_, prev := t.prevCommon[h]
	return prev
}

func (t *distinctTracker) observe(key string, ip netip.Addr, now time.Time, window time.Duration) int {
	b := HostNet(ip).Addr().As16()
	h := maphash.Bytes(t.seed, b[:])
	nowN := now.UnixNano()
	cutoff := nowN - int64(window)
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.keys[key]
	if s == nil {
		if len(t.keys) >= t.maxKeys {
			t.evict(cutoff)
		}
		s = &ipSet{seen: map[uint64]int64{}}
		t.keys[key] = s
	}
	s.lastUsed = nowN
	if _, ok := s.seen[h]; ok || len(s.seen) < maxIPsPerKey {
		s.seen[h] = nowN
	}
	// Pruning is amortised: at most once per second per key, so a busy
	// common key costs O(1) per request.
	if nowN-s.lastPrune > int64(time.Second) {
		s.lastPrune = nowN
		for k, ts := range s.seen {
			if ts < cutoff {
				delete(s.seen, k)
			}
		}
	}
	return len(s.seen)
}

func (t *distinctTracker) count(key string, since time.Time) (n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.keys[key]; s != nil {
		for _, at := range s.seen {
			if at >= since.UnixNano() {
				n++
			}
		}
	}
	return n
}

// evict frees space in a batch so the cost is amortised across many new
// keys, until one sixteenth of capacity is free: idle keys go first, then
// those seen from the fewest addresses. A client can invent any number of
// fingerprints, but has few addresses to send them from, so it cannot push
// out what is known about popular ones.
func (t *distinctTracker) evict(cutoff int64) {
	target := t.maxKeys - max(t.maxKeys/16, 1)
	drop := func(which func(*ipSet) bool) {
		for k, s := range t.keys {
			if len(t.keys) <= target {
				return
			}
			if which(s) {
				delete(t.keys, k)
			}
		}
	}
	drop(func(s *ipSet) bool { return s.lastUsed < cutoff })
	for _, most := range []int{1, 8, maxIPsPerKey} {
		drop(func(s *ipSet) bool { return len(s.seen) <= most })
	}
}
