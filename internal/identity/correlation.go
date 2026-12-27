package identity

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"hash/maphash"
	"maps"
	"net/netip"
	"regexp"
	"slices"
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
		tracker:   newDistinctTracker(maxKeys, threshold),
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
	pairs   int // addresses of all keys, at most maxPairs
	most    int // maxPairs, but for tests
	enough  int // addresses that say all there is to know about a key
	seed    maphash.Seed
	// common holds hashed inputs that were common in the current or the
	// previous salt period, so the flag survives a rotation.
	common, prevCommon map[uint64]struct{}
}

type ipSet struct {
	seen      map[uint64]int64 // hashed IP (or IPv6 /64) -> last seen unix nanos
	lastUsed  int64
	lastPrune int64
	most      int // addresses there have been, for which seen has space
}

// maxIPsPerKey bounds memory per key; counts saturate here, which is far
// above any useful "common" threshold.
const maxIPsPerKey = 1024

// maxPairs bounds the addresses of all keys together, at about 30 bytes each.
// Whoever has many addresses can send as many fingerprints from each.
const maxPairs = 500_000

// maxKeysPerIP is how many fingerprints an address may have when room is needed.
// Whoever has more invents them, or is many people: these are not needed to tell
// that a browser is popular.
const maxKeysPerIP = 64

func newDistinctTracker(maxKeys, threshold int) *distinctTracker {
	if maxKeys <= 0 {
		maxKeys = 100000
	}
	return &distinctTracker{maxKeys: maxKeys, most: maxPairs, enough: min(max(2*threshold, 64), maxIPsPerKey), keys: map[string]*ipSet{}, seed: maphash.MakeSeed(),
		common: map[uint64]struct{}{}, prevCommon: map[uint64]struct{}{}}
}

// rotate starts a new salt period: per-key IP sets restart, and the set of
// common inputs moves to prevCommon so popular fingerprints stay common.
func (t *distinctTracker) rotate() {
	t.mu.Lock()
	t.keys, t.pairs = map[string]*ipSet{}, 0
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
	if _, ok := s.seen[h]; ok {
		s.seen[h] = nowN
	} else if len(s.seen) < maxIPsPerKey {
		if t.pairs >= t.most {
			if t.shrink(cutoff); t.keys[key] == nil {
				s.seen = map[uint64]int64{}
				t.keys[key] = s
			}
		}
		s.seen[h] = nowN
		s.most = max(s.most, len(s.seen))
		t.pairs++
	}
	// Pruning is amortised: at most once per second per key, so a busy
	// common key costs O(1) per request.
	if nowN-s.lastPrune > int64(time.Second) {
		s.lastPrune = nowN
		t.prune(s, cutoff)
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

// prune forgets the addresses that a key has not been seen from lately.
func (t *distinctTracker) prune(s *ipSet, cutoff int64) {
	for k, ts := range s.seen {
		if ts < cutoff {
			delete(s.seen, k)
			t.pairs--
		}
	}
	s.compact()
}

// compact gives back the space of what was forgotten: a map does not get smaller.
func (s *ipSet) compact() {
	if s.most >= 32 && len(s.seen) < s.most/4 {
		seen := make(map[uint64]int64, len(s.seen))
		maps.Copy(seen, s.seen)
		s.seen, s.most = seen, len(seen)
	}
}

// shrink makes room for more addresses, until a quarter of it is free: what is over
// goes first, then all but some addresses of the keys that have most, as these
// have more than it takes to tell that many visitors have them. If that is not
// enough, keys with one address go, and then those that were not used for longest.
// A browser that many visitors have is used all the time, and none of thousands that
// somebody has invented is.
func (t *distinctTracker) shrink(cutoff int64) {
	target := t.most / 4 * 3
	for k, s := range t.keys {
		if t.prune(s, cutoff); len(s.seen) == 0 && s.lastUsed < cutoff {
			delete(t.keys, k)
		}
	}
	if t.pairs > target {
		t.forgetInventors()
	}
	for most := maxIPsPerKey; t.pairs > target && most > t.enough; {
		most = max(most/2, t.enough)
		for _, s := range t.keys {
			if len(s.seen) <= most {
				continue
			}
			kept := make(map[uint64]int64, most) // a map does not get smaller
			for k, ts := range s.seen {
				if len(kept) == most {
					break
				}
				kept[k] = ts
			}
			t.pairs -= len(s.seen) - most
			s.seen, s.most = kept, most
		}
	}
	if t.pairs <= target {
		return
	}
	type aged struct {
		key  string
		used int64
	}
	rest := make([]aged, 0, len(t.keys))
	for k, s := range t.keys {
		if len(s.seen) > 1 {
			rest = append(rest, aged{k, s.lastUsed})
		} else if t.pairs > target {
			t.drop(k, s)
		}
	}
	slices.SortFunc(rest, func(a, b aged) int { return cmp.Compare(a.used, b.used) })
	for _, x := range rest {
		if t.pairs <= target {
			return
		}
		t.drop(x.key, t.keys[x.key])
	}
}

// forgetInventors forgets the addresses that have very many fingerprints. Some
// share a counter, which gets to 8 on average if all addresses differ.
func (t *distinctTracker) forgetInventors() {
	has := make([]uint32, 1<<16)
	for _, s := range t.keys {
		for h := range s.seen {
			has[h&0xffff]++
		}
	}
	for _, s := range t.keys {
		before := len(s.seen)
		maps.DeleteFunc(s.seen, func(h uint64, _ int64) bool { return has[h&0xffff] > maxKeysPerIP })
		t.pairs -= before - len(s.seen)
		s.compact()
	}
}

func (t *distinctTracker) drop(key string, s *ipSet) {
	t.pairs -= len(s.seen)
	delete(t.keys, key)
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
				t.drop(k, s)
			}
		}
	}
	drop(func(s *ipSet) bool { return s.lastUsed < cutoff })
	for _, most := range []int{1, 8, maxIPsPerKey} {
		drop(func(s *ipSet) bool { return len(s.seen) <= most })
	}
}
