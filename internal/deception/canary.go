package deception

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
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

// Issue creates a canary value for decoy issued to key. The value is
// derived from a per-deployment secret plus randomness, so values are
// unique per client and per request and reveal nothing.
func (r *Registry) Issue(decoy string, key scoring.Key) Canary {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	m := hmac.New(sha256.New, r.secret)
	m.Write(nonce)
	m.Write([]byte(decoy))
	m.Write([]byte(key.Val))
	raw := strings.ToUpper(b32.EncodeToString(m.Sum(nil)))[:canaryLen]
	c := Canary{Value: r.tag + raw, Decoy: decoy, IssuedTo: key, IssuedAt: r.now()}
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.lru.Len() >= r.max {
		back := r.lru.Back()
		delete(r.m, back.Value.(*Canary).Value)
		r.lru.Remove(back)
	}
	cp := c
	r.m[c.Value] = r.lru.PushFront(&cp)
	return c
}

// Lookup returns the canary for value if it was issued and has not
// expired.
func (r *Registry) Lookup(value string) (Canary, bool) {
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
