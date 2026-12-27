package proxy

import (
	"hash/maphash"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// gonePages tells when a 404 is not for what the request asks. While an
// application is replaced, many servers answer everything with it, and visitors
// ask for dozens of pages that were there a moment ago.
//
// One that the application has served to the same address before, to the letter,
// is no try. What it has served to others may be one, as some applications hide
// with a 404 what somebody may not see. Only while the whole site is away does no
// 404 say anything: several pages that many could have are missing for several
// visitors, one of them for somebody who had it, and nothing has worked since. A
// site is all that a route leads to, because a visitor may send any name. Someone
// with several addresses may bring that about where nobody else is, by leaving out
// a cookie for example, so it goes for a few pages of each address only.
type gonePages struct {
	once  sync.Once
	seed  maphash.Seed
	mu    sync.Mutex
	own   lately               // pages with the address that had them
	had   lately               // pages with one of hostKinds, for the addresses that had them
	sites map[string]*siteAway // by route
}

// siteAway is what is missing on a site since something worked there last.
type siteAway struct {
	since time.Time
	own   uint64            // a page with the address that had it
	pages [awayPages]uint64 // as they were asked for, with the query
	paths [awayPages]uint64 // of them, each once
	hosts [awayHosts]uint64
	// spent is, by address, how many pages have been forgiven that it did not have,
	// since spentAt. That goes on when the site is back and away once more.
	spent   map[uint64]int
	spentAt time.Time
}

const (
	// maxGone bounds the pages remembered, see lately.
	maxGone = 65536
	// awayPages and awayHosts are how many pages have to be missing, and for how
	// many addresses, for a site to be away, and awayFor is how long it can be.
	// Each of the pages has been there for as many addresses.
	awayPages = 5
	awayHosts = 3
	awayFor   = 10 * time.Minute
	// awayEach is how many pages that an address did not have are forgiven while the
	// site is away, and awaySpent bounds the addresses for which they are counted.
	awayEach  = 15
	awaySpent = 16384
	// hostKinds is how many addresses are told apart for a page, at most.
	hostKinds = 8
)

// note records an answer of the application, and reports whether it is a 404 for
// which the request is not to blame, and whether the same address has had the
// page before, whatever it gets now.
func (g *gonePages) note(rc *RequestContext, status int, now time.Time) (blameless, had bool) {
	r := rc.Request
	if r.URL == nil {
		return false, false
	}
	worked := status >= 200 && status < 300 || status == http.StatusNotModified
	missing := status == http.StatusNotFound
	// Whoever is sent elsewhere or not let in has met the application as well.
	there := worked || status >= 300 && status < 400 || status == http.StatusUnauthorized || status == http.StatusForbidden
	if !worked && scoring.HeaderTricks(r.Header) != 0 {
		missing = false
	} else {
		had = !worked
	}
	g.once.Do(func() { g.seed, g.sites = maphash.MakeSeed(), map[string]*siteAway{} })
	path, site := scoring.RequestPath(r.URL), rc.Route
	host := g.hostHash(rc.Client.IP)
	place := maphash.Comparable(g.seed, [4]string{site, hostName(truncHost(r.Host)), truncMethod(r.Method), path})
	page := maphash.Comparable(g.seed, [2]any{place, r.URL.RawQuery})
	own := maphash.Comparable(g.seed, [2]uint64{page, host})
	read := r.Method == http.MethodGet || r.Method == http.MethodHead // others have more in the body

	g.mu.Lock()
	defer g.mu.Unlock()
	had = had && g.own.has(own)
	away := g.sites[site]
	if there {
		if worked && read {
			g.own.add(own, maxGone)
			g.had.add(g.kind(page, host%hostKinds), maxGone)
		}
		if away != nil && !scoring.IsAssetPath(path) { // another server may have these
			// What was missing for a while has to be there for several again, or
			// someone who can remove pages could bring this about at will.
			for _, p := range away.pages {
				for k := range uint64(hostKinds) {
					g.had.drop(g.kind(p, k))
				}
			}
			g.own.drop(away.own)
			*away = siteAway{spent: away.spent, spentAt: away.spentAt}
		}
	}
	if !missing {
		return false, had
	}
	if read && g.common(page) {
		if away == nil {
			away = &siteAway{}
			g.sites[site] = away // there are as many as routes
		}
		if away.since.IsZero() {
			away.since = now
		}
		if put(away.paths[:], place) {
			put(away.pages[:], page)
		}
		put(away.hosts[:], host)
		if had {
			away.own = own
		}
	}
	return had || away != nil && away.whole(now) && away.spend(host, now), had
}

func (g *gonePages) hostHash(ip netip.Addr) uint64 {
	return maphash.String(g.seed, identity.HostNet(ip).String())
}

func (g *gonePages) kind(page, kind uint64) uint64 {
	return maphash.Comparable(g.seed, [2]uint64{page, kind})
}

// common reports whether several addresses have had the page.
func (g *gonePages) common(page uint64) bool {
	n := 0
	for k := range uint64(hostKinds) {
		if g.had.has(g.kind(page, k)) {
			n++
		}
	}
	return n >= awayHosts
}

// whole reports whether there is enough to say that the whole site is away.
func (a *siteAway) whole(now time.Time) bool {
	return a.own != 0 && !slices.Contains(a.pages[:], 0) && !slices.Contains(a.hosts[:], 0) && now.Sub(a.since) <= awayFor
}

// spend reports whether an address has any page left that is forgiven.
func (a *siteAway) spend(host uint64, now time.Time) bool {
	if a.spent == nil || now.Sub(a.spentAt) > awayFor {
		a.spent, a.spentAt = map[uint64]int{}, now
	}
	n, ok := a.spent[host]
	if n >= awayEach || !ok && len(a.spent) >= awaySpent {
		return false
	}
	a.spent[host] = n + 1
	return true
}

// put adds x to a set that has room for a few, and reports whether it did.
func put(set []uint64, x uint64) bool {
	i := slices.Index(set, 0)
	if i < 0 || slices.Contains(set, x) {
		return false
	}
	set[i] = x
	return true
}
