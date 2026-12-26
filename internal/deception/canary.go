package deception

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// Canary is a unique fake secret issued to one client by a decoy.
type Canary struct {
	Value    string
	Decoy    string
	IssuedTo scoring.Key
	IssuedAt time.Time

	// Sealed reports that the registry does not know the canary, but its
	// value proves that it is one of this deployment: another replica issued
	// it, or this one did before it was restarted. IssuedTo is not known
	// then, IssuedAt is to the hour, and of the decoy there is a hash.
	Sealed        bool
	client, decoy uint32
}

// CanaryRegistry issues canaries and recognises them when they come back.
type CanaryRegistry interface {
	Issue(decoy string, key scoring.Key) Canary
	Lookup(value string) (Canary, bool)
}

// tagLen is the length of the per-deployment marker every canary value
// starts with, so requests can be scanned cheaply before a registry lookup.
// The marker is derived from the deployment secret rather than fixed in
// source, so it cannot be published as a "skip values containing X" rule.
const tagLen = 3

// canaryLen is the length of the random part.
const canaryLen = 20

// Registry is a bounded, LRU canary registry with a TTL.
type Registry struct {
	tag    string              // per-deployment marker
	issued map[string][]string // key|decoy -> values already issued (re-used)
	mu     sync.Mutex
	ttl    time.Duration
	max    int
	m      map[string]*list.Element
	lru    *list.List
	secret []byte
	now    func() time.Time
}

// NewRegistry returns a registry holding at most max canaries for ttl.
func NewRegistry(max int, ttl time.Duration) *Registry {
	return NewRegistryWithSecret(max, ttl, nil)
}

// NewRegistryWithSecret derives the canary marker and values from secret
// (random when nil).
func NewRegistryWithSecret(max int, ttl time.Duration, secret []byte) *Registry {
	if max <= 0 {
		max = 100000
	}
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	sec := append([]byte(nil), secret...)
	if len(sec) == 0 {
		sec = make([]byte, 32)
		_, _ = rand.Read(sec)
	}
	m := hmac.New(sha256.New, sec)
	m.Write([]byte("bindii-canary-tag"))
	tag := strings.ToUpper(b32.EncodeToString(m.Sum(nil)))[:tagLen]
	return &Registry{tag: tag, issued: map[string][]string{}, ttl: ttl, max: max, m: map[string]*list.Element{}, lru: list.New(), secret: sec, now: time.Now}
}

// IssueN returns the n-th canary value issued to key for decoy, re-using
// values already issued within the TTL. A client that requests the same
// decoy repeatedly therefore gets the same values back instead of flooding
// the registry, while different clients get different values.
func (r *Registry) IssueN(decoy string, key scoring.Key, n int) Canary {
	id := key.Val + "|" + decoy
	r.mu.Lock()
	if vals := r.issued[id]; n <= len(vals) {
		if el, ok := r.m[vals[n-1]]; ok {
			c := el.Value.(*Canary)
			if r.now().Sub(c.IssuedAt) <= r.ttl {
				r.lru.MoveToFront(el)
				r.mu.Unlock()
				return *c
			}
		}
		r.issued[id] = vals[:n-1]
	}
	r.mu.Unlock()
	c := r.Issue(decoy, key)
	r.mu.Lock()
	if _, ok := r.issued[id]; !ok && len(r.issued) >= r.max {
		// Bounded: drop one arbitrary entry (map order is random) rather
		// than resetting idempotency for every client at once.
		for k := range r.issued {
			delete(r.issued, k)
			break
		}
	}
	r.issued[id] = append(r.issued[id], c.Value)
	r.mu.Unlock()
	return c
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Issue creates a canary value for decoy issued to key. Values are unique per
// client and per request and reveal nothing to anyone without the secret.
func (r *Registry) Issue(decoy string, key scoring.Key) Canary {
	c := Canary{Decoy: decoy, IssuedTo: key, IssuedAt: r.now()}
	r.mu.Lock()
	defer r.mu.Unlock()
	for range 10 {
		c.Value = r.tag + r.seal(c.IssuedAt, key, decoy)
		if _, taken := r.m[c.Value]; !taken {
			break
		}
	}
	if el, taken := r.m[c.Value]; taken { // the same client, decoy and hour
		r.lru.MoveToFront(el)
		return *el.Value.(*Canary)
	}
	for r.lru.Len() >= r.max {
		back := r.lru.Back()
		delete(r.m, back.Value.(*Canary).Value)
		r.lru.Remove(back)
	}
	cp := c
	r.m[c.Value] = r.lru.PushFront(&cp)
	return c
}

// The random-looking part of a canary has 100 bits: 48 that authenticate the
// other 52, which are encrypted with a key that depends on the first. Two
// canaries have nothing in common that shows.
const (
	sealBytes  = 6
	hourBits   = 14 // almost two years; canaries live 90 days at most
	clientBits = 12
	decoyBits  = 8
	randomBits = 18
)

// seal returns the part of a canary after the marker.
func (r *Registry) seal(at time.Time, key scoring.Key, decoy string) string {
	var random [4]byte
	_, _ = rand.Read(random[:])
	v := uint64(at.Unix()/3600) & (1<<hourBits - 1) // #nosec G115 -- after 1970
	v = v<<clientBits | uint64(r.short("client", key.Kind.String()+"|"+key.Val, clientBits))
	v = v<<decoyBits | uint64(r.short("decoy", decoy, decoyBits))
	v = v<<randomBits | uint64(binary.BigEndian.Uint32(random[:])>>(32-randomBits))
	var plain [7]byte // 52 bits, and four that are zero
	for i, x := len(plain)-1, v<<4; i >= 0; i, x = i-1, x>>8 {
		plain[i] = byte(x) // #nosec G115 -- the lowest byte
	}
	mac := r.derive("seal", plain[:])[:sealBytes]
	raw := append([]byte(nil), mac...)
	for i, k := range r.derive("mask", mac)[:len(plain)] {
		raw = append(raw, plain[i]^k)
	}
	return b32.EncodeToString(raw)[:canaryLen]
}

// open checks the seal of a canary, and returns what is in it. It takes two
// HMACs, so not under the lock, and see maxSeals.
func (r *Registry) open(value string) (Canary, bool) {
	raw, err := b32.DecodeString(strings.TrimPrefix(value, r.tag) + "A") // the length has to be possible
	if err != nil || len(value) != tagLen+canaryLen || len(raw) != sealBytes+7 {
		return Canary{}, false
	}
	mac, plain := raw[:sealBytes], raw[sealBytes:]
	for i, k := range r.derive("mask", mac)[:len(plain)] {
		plain[i] ^= k
	}
	plain[len(plain)-1] &= 0xf0
	if !hmac.Equal(mac, r.derive("seal", plain)[:sealBytes]) {
		return Canary{}, false
	}
	v := uint64(0)
	for _, b := range plain {
		v = v<<8 | uint64(b)
	}
	v >>= 4 + randomBits
	c := Canary{Value: value, Sealed: true, decoy: uint32(v & (1<<decoyBits - 1))} // #nosec G115 -- masked
	c.client = uint32(v >> decoyBits & (1<<clientBits - 1))                        // #nosec G115 -- masked
	now := r.now().Unix() / 3600
	age := (now - int64(v>>(decoyBits+clientBits))) & (1<<hourBits - 1) // #nosec G115 -- 14 bits
	if age == 1<<hourBits-1 {
		age = 0 // the clock of another replica is ahead
	}
	c.IssuedAt = time.Unix((now-age)*3600, 0)
	// It was issued within that hour, so it may be almost an hour younger.
	return c, time.Duration(age-1)*time.Hour < r.ttl
}

// derive returns a keyed hash for one purpose.
func (r *Registry) derive(purpose string, data []byte) []byte {
	m := hmac.New(sha256.New, r.secret)
	m.Write([]byte("bindii-canary-" + purpose + "\x00"))
	m.Write(data)
	return m.Sum(nil)
}

func (r *Registry) short(purpose, s string, bits int) uint32 {
	return binary.BigEndian.Uint32(r.derive(purpose, []byte(s))) >> (32 - bits)
}

// Own reports whether a canary was issued to one of these keys.
func (r *Registry) Own(c Canary, keys []scoring.Key) bool {
	return slices.ContainsFunc(keys, func(k scoring.Key) bool {
		if c.Sealed {
			return r.short("client", k.Kind.String()+"|"+k.Val, clientBits) == c.client
		}
		return k == c.IssuedTo
	})
}

// Lookup returns the canary for value if it was issued and has not
// expired.
func (r *Registry) Lookup(value string) (Canary, bool) {
	if c, ok := r.known(value); ok {
		return c, true
	}
	return r.open(value)
}

// known returns a canary that the registry has.
func (r *Registry) known(value string) (Canary, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	el, ok := r.m[value]
	if !ok {
		return Canary{}, false
	}
	c := el.Value.(*Canary)
	if r.now().Sub(c.IssuedAt) > r.ttl {
		delete(r.m, value)
		r.lru.Remove(el)
		return Canary{}, false
	}
	r.lru.MoveToFront(el) // canaries in active use are evicted last
	return *c, true
}

// Len returns the number of live canaries.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lru.Len()
}

// Find returns canary-shaped tokens found in s (at most 8). The caller
// checks each against the registry.
func (r *Registry) Find(s string) []string { return findCanaries(s, r.tag) }

// maxTagHits bounds the candidates examined in one string. Anyone who has
// seen a canary knows the tag, and could repeat it to make the scan slow.
const maxTagHits = 4096

// findCanaries finds canary-shaped tokens that start with canaryTag.
func findCanaries(s, canaryTag string) []string {
	var out []string
	for i, hits := 0, 0; i < len(s) && len(out) < 8 && hits < maxTagHits; hits++ {
		j := strings.Index(s[i:], canaryTag)
		if j < 0 {
			break
		}
		start := i + j
		end := start + len(canaryTag) + canaryLen
		if end <= len(s) && isB32(s[start+len(canaryTag):end]) && (end == len(s) || !isB32(s[end:end+1])) {
			out = append(out, s[start:end])
			i = end
			continue
		}
		i = start + 1 // the marker itself may begin inside this one
	}
	return out
}

func isB32(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}
