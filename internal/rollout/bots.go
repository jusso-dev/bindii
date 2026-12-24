package rollout

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Provider describes a search engine crawler for forward-confirmed reverse
// DNS: the user agent token it announces and the hostname suffixes its
// crawlers resolve to.
type Provider struct {
	Name     string
	UAToken  string
	Suffixes []string
}

// Providers are the crawler providers with published verification
// guidance.
var Providers = map[string]Provider{
	// Googlebot itself only resolves under googlebot.com. Google's other
	// names must not pass: google-proxy-*.google.com are fetchers that act
	// for a visitor, and customers' machines are under googleusercontent.com.
	"google":     {Name: "google", UAToken: "googlebot", Suffixes: []string{".googlebot.com"}},
	"bing":       {Name: "bing", UAToken: "bingbot", Suffixes: []string{".search.msn.com"}},
	"apple":      {Name: "apple", UAToken: "applebot", Suffixes: []string{".applebot.apple.com"}},
	"duckduckgo": {Name: "duckduckgo", UAToken: "duckduckbot", Suffixes: []string{".duckduckgo.com"}},
	"yandex":     {Name: "yandex", UAToken: "yandex", Suffixes: []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
	"baidu":      {Name: "baidu", UAToken: "baiduspider", Suffixes: []string{".baidu.com", ".baidu.jp"}},
}

// Resolver is the DNS interface used for verification (net.Resolver
// satisfies it).
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type botEntry struct {
	verified bool
	provider string
	expires  time.Time
	pending  bool
}

// verdict of one forward-confirmed reverse DNS check.
type dnsVerdict int

const (
	dnsVerified dnsVerdict = iota
	dnsRejected            // confirmed: no matching name, or forward mismatch
	dnsError               // transient: timeout or resolver failure
)

// errorTTL caches transient DNS failures briefly.
const errorTTL = time.Minute

// BotVerifier verifies crawlers with forward-confirmed reverse DNS. Lookups
// run in the background and never block requests: until a result is
// cached, the client is treated as unverified.
type BotVerifier struct {
	providers []Provider
	res       Resolver
	ttl       time.Duration
	timeout   time.Duration
	now       func() time.Time

	mu      sync.Mutex
	cache   map[netip.Addr]*botEntry
	max     int
	sem     chan struct{}
	workers sync.WaitGroup
}

// NewBotVerifier returns a verifier for the named providers.
func NewBotVerifier(names []string, res Resolver, ttl, timeout time.Duration) *BotVerifier {
	if res == nil {
		res = net.DefaultResolver
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	v := &BotVerifier{res: res, ttl: ttl, timeout: timeout, now: time.Now, cache: map[netip.Addr]*botEntry{}, max: 100000, sem: make(chan struct{}, 16)}
	for _, n := range names {
		if p, ok := Providers[n]; ok {
			v.providers = append(v.providers, p)
		}
	}
	return v
}

// claimed returns the provider whose crawler the user agent claims to be.
func (v *BotVerifier) claimed(ua string) (Provider, bool) {
	l := strings.ToLower(ua)
	for _, p := range v.providers {
		if strings.Contains(l, p.UAToken) {
			return p, true
		}
	}
	return Provider{}, false
}

// Verified reports whether ip is a verified crawler for the provider its
// user agent claims. It never blocks: a cache miss starts a background
// lookup and returns false.
func (v *BotVerifier) Verified(ip netip.Addr, ua string) (string, bool) {
	if v == nil || !ip.IsValid() {
		return "", false
	}
	p, ok := v.claimed(ua)
	if !ok {
		return "", false
	}
	ip = ip.Unmap()
	now := v.now()
	v.mu.Lock()
	e, hit := v.cache[ip]
	ok = hit && e.verified && e.provider == p.Name
	if hit && (e.pending || now.Before(e.expires)) {
		v.mu.Unlock()
		if ok {
			return p.Name, true
		}
		return "", false
	}
	if !hit && len(v.cache) >= v.max {
		v.evictLocked()
	}
	// Stale while revalidating: an expired entry keeps its verdict until
	// the new lookup completes, so a verified crawler is not briefly
	// unverified at every refresh.
	stale := botEntry{pending: true}
	if hit {
		stale.verified, stale.provider = e.verified, e.provider
	}
	v.cache[ip] = &stale
	v.mu.Unlock()
	select {
	case v.sem <- struct{}{}:
		v.workers.Add(1)
		go func() {
			defer v.workers.Done()
			defer func() { <-v.sem }()
			verdict := v.check(ip, p)
			v.mu.Lock()
			switch verdict {
			case dnsVerified:
				v.cache[ip] = &botEntry{verified: true, provider: p.Name, expires: v.now().Add(v.ttl)}
			case dnsRejected:
				v.cache[ip] = &botEntry{expires: v.now().Add(v.ttl)}
			default:
				// A transient failure keeps the previous verdict (a verified
				// crawler stays verified through a DNS blip) and is retried
				// after a minute.
				ne := &botEntry{expires: v.now().Add(errorTTL)}
				if hit {
					ne.verified, ne.provider = e.verified, e.provider
				}
				v.cache[ip] = ne
			}
			v.mu.Unlock()
		}()
	default:
		// Too many lookups in flight: restore the previous entry (or forget
		// the pending marker) so a later request retries.
		v.mu.Lock()
		if hit {
			v.cache[ip] = e
		} else {
			delete(v.cache, ip)
		}
		v.mu.Unlock()
	}
	if ok {
		return p.Name, true
	}
	return "", false
}

// Check runs a synchronous verification (used by tests and the CLI).
func (v *BotVerifier) Check(ip netip.Addr, ua string) (string, bool) {
	p, ok := v.claimed(ua)
	if !ok {
		return "", false
	}
	if v.check(ip.Unmap(), p) == dnsVerified {
		return p.Name, true
	}
	return "", false
}

// evictLocked drops an entry from a small random sample, preferring
// unverified ones, so a flood of spoofed crawler user agents cannot push
// verified crawlers out of the cache.
func (v *BotVerifier) evictLocked() {
	var victim netip.Addr
	var ve *botEntry
	n := 0
	for k, e := range v.cache {
		if ve == nil || (ve.verified && !e.verified) || (ve.verified == e.verified && e.expires.Before(ve.expires)) {
			victim, ve = k, e
		}
		n++
		if n >= 16 {
			break
		}
	}
	delete(v.cache, victim)
}

// check performs forward-confirmed reverse DNS: the PTR name must end in a
// provider suffix, and resolving that name must return the same IP. "Not
// found" answers are confirmed rejections; timeouts and other resolver
// failures are transient.
func (v *BotVerifier) check(ip netip.Addr, p Provider) dnsVerdict {
	ctx, cancel := context.WithTimeout(context.Background(), v.timeout)
	defer cancel()
	names, err := v.res.LookupAddr(ctx, ip.String())
	if err != nil {
		if notFound(err) {
			return dnsRejected
		}
		return dnsError
	}
	transient := false
	for _, name := range names {
		host := strings.ToLower(strings.TrimSuffix(name, "."))
		if !hasSuffix(host, p.Suffixes) {
			continue
		}
		addrs, err := v.res.LookupIPAddr(ctx, host)
		if err != nil {
			if !notFound(err) {
				transient = true
			}
			continue
		}
		for _, a := range addrs {
			if got, ok := netip.AddrFromSlice(a.IP); ok && got.Unmap() == ip {
				return dnsVerified
			}
		}
	}
	if transient {
		return dnsError
	}
	return dnsRejected
}

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func hasSuffix(host string, suffixes []string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// Wait waits for in-flight background lookups (tests).
func (v *BotVerifier) Wait() { v.workers.Wait() }
