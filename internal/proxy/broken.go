package proxy

import (
	"fmt"
	"hash/maphash"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

const (
	// failingHosts is how many others a request has to have failed for.
	failingHosts = 2
	// failingFor is how long that is remembered.
	failingFor = 10 * time.Minute
	// maxFailing bounds the failing requests remembered, and maxFailingHosts
	// the hosts of each.
	maxFailing      = 4096
	maxFailingHosts = 8
	// maxWorked bounds what is remembered of requests that worked, see lately. It
	// is up to four shapes for each.
	maxWorked = 4 * 32768
	// inARow is how often a request with numbers to calculate with has to fail,
	// and never work in between, to have what happens to it called an outage.
	inARow = 5
	// maxCompared is the size of a request, and of its body, up to which it is
	// compared with others.
	maxCompared = 8 << 10
)

// brokenRequests knows the requests that are not to blame for a server error:
// those that worked before, and those that fail for others, too. That is what
// pages send when the application behind them breaks. Such an answer says
// nothing about the one who asks, and nobody can learn from it.
//
// A redirect is no success: whoever has no session may get one to the page where
// people sign in, whatever is in the request.
//
// Whoever attacks an endpoint gets errors as well, but for requests that have
// not worked, and that nobody else has sent. No address vouches for itself, and
// the first to send something is not let off: with any number of addresses, all
// that is new counts. The fingerprint does not matter, because the visitors may
// all have the browser that their company has chosen.
type brokenRequests struct {
	once   sync.Once
	seed   maphash.Seed
	mu     sync.Mutex
	failed map[uint64]*failing
	worked lately
	// rows counts how often requests have failed since they last worked, whatever
	// the numbers in them. Only those with numbers to calculate with are there.
	rows map[uint64]int
}

type failing struct {
	last  time.Time
	hosts []netip.Prefix
}

// note records an answer of the application, and reports whether it is a server
// error for which the request is not to blame, and how often exactly the same
// request, but for times, worked before: 1 is once, and 2 more often. The latter
// is a sign of an outage. That a request like it worked is none: somebody can ask
// for page 1 first, and then for page 99999999999999999999.
func (b *brokenRequests) note(rc *RequestContext, status int, now time.Time) (broken bool, worked int) {
	failed := status == http.StatusInternalServerError || status == http.StatusNotImplemented // from 502 on, it is a gateway's
	if !failed && (status < 200 || status >= 300) && status != http.StatusNotModified || !allKnown(rc) {
		return false, 0
	}
	b.once.Do(func() {
		b.seed, b.failed, b.rows = maphash.MakeSeed(), map[uint64]*failing{}, map[uint64]int{}
	})
	r := rc.Request
	kind, form := kindOf(r.Header), scoring.MediaType(r.Header.Get("Content-Type")) == "application/x-www-form-urlencoded"
	body := string(scoring.Text(rc.bodyPrefix, r.Header.Get("Content-Type")))
	shape := func(like scoring.Likeness) uint64 {
		return scoring.Shape(b.seed, like, truncMethod(r.Method), rc.Route+" "+scoring.RequestPath(r.URL), r.URL.RawQuery, body, kind, form)
	}
	k, loose, exact := shape(scoring.ShapeUsual), shape(scoring.ShapeWords), shape(scoring.ShapeExact)
	b.mu.Lock()
	defer b.mu.Unlock()
	if !failed {
		b.worked.add(k, maxWorked)
		if b.worked.has(exact) {
			b.worked.add(exact+1, maxWorked) // twice
		}
		b.worked.add(exact, maxWorked)
		if loose != k {
			b.worked.add(loose, maxWorked)
			delete(b.rows, loose)
		}
		return false, 0
	}
	broken = b.others(k, identity.HostNet(rc.Client.IP), now) >= failingHosts || b.worked.has(k)
	if b.worked.has(exact + 1) {
		worked = 2
	} else if b.worked.has(exact) {
		worked = 1
	}
	// Whoever reads a database letter by letter is told by errors that come now
	// and then. In an outage, pages that ask for one thing after another get
	// nothing else.
	if loose != k && b.worked.has(loose) {
		if _, ok := b.rows[loose]; !ok && len(b.rows) >= maxFailing {
			for old := range b.rows { // any, as the order is random
				delete(b.rows, old)
				break
			}
		}
		b.rows[loose]++
		broken = broken || b.rows[loose] > inARow
	}
	return broken, worked
}

// kindOf returns what has to be the same besides the text of two requests: how
// the body is to be read, and whether there is a session. Without one an
// application may answer the same to everything. Of the other headers only what
// may be an attack counts, as it does for the detectors.
func kindOf(h http.Header) string {
	ct := h.Get("Content-Type")
	if mt, params, err := mime.ParseMediaType(ct); err == nil && params["boundary"] != "" {
		delete(params, "boundary") // new each time
		ct = mime.FormatMediaType(mt, params)
	}
	return fmt.Sprintf("%t %t %q %q %x", h.Get("Cookie") != "", h.Get("Authorization") != "", h.Get("Content-Encoding"), ct, scoring.HeaderTricks(h))
}

// allKnown reports whether all of a request is known, and not too much. What
// has not been inspected could be anything.
func allKnown(rc *RequestContext) bool {
	r, n := rc.Request, int64(len(rc.bodyPrefix))
	switch {
	case len(r.URL.Path)+len(r.URL.RawQuery) > maxCompared || n > maxCompared || rc.bodyErr != nil:
		return false
	case rc.late != nil && !rc.bodyRead:
		return rc.late.whole()
	case !rc.bodyRead:
		return r.ContentLength == 0
	case r.ContentLength < 0:
		return n < rc.maxBody
	}
	return n == r.ContentLength
}

// others returns how many other hosts a request has failed for, and records
// that it has for this one.
func (b *brokenRequests) others(k uint64, host netip.Prefix, now time.Time) int {
	f := b.failed[k]
	if f == nil || now.Sub(f.last) > failingFor {
		if f == nil && len(b.failed) >= maxFailing {
			for k := range b.failed { // any, as the order is random
				delete(b.failed, k)
				break
			}
		}
		f = &failing{}
		b.failed[k] = f
	}
	f.last = now
	n := len(f.hosts)
	if slices.Contains(f.hosts, host) {
		return n - 1
	}
	if n >= maxFailingHosts {
		f.hosts = f.hosts[1:]
	}
	f.hosts = append(f.hosts, host)
	return n
}
