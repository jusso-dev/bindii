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

const (
	// failingHosts is how many others a request has to have failed for.
	failingHosts = 2
	// failingFor is how long that is remembered.
	failingFor = 10 * time.Minute
	// maxFailing bounds the failing requests remembered, and maxFailingHosts
	// the hosts of each.
	maxFailing      = 4096
	maxFailingHosts = 8
	// maxWorked bounds the requests remembered to have worked. There are at
	// least as many of the latest, and at most twice as many.
	maxWorked = 32768
	// maxCompared is the size of a request, and of its body, up to which it is
	// compared with others.
	maxCompared = 8 << 10
)

// brokenRequests knows the requests that are not to blame for a server error:
// those that worked before, and those that fail for others, too. That is what
// pages send when the application behind them breaks. Such an answer says
// nothing about the one who asks, and nobody can learn from it.
//
// Whoever attacks an endpoint gets errors as well, but for requests that have
// not worked, and that nobody else has sent. No address vouches for itself, and
// the first to send something is not let off: with any number of addresses, all
// that is new counts. The fingerprint does not matter, because the visitors may
// all have the browser that their company has chosen.
type brokenRequests struct {
	once        sync.Once
	seed        maphash.Seed
	mu          sync.Mutex
	failed      map[uint64]*failing
	worked, old map[uint64]struct{}
}

type failing struct {
	last  time.Time
	hosts []netip.Prefix
}

// note records an answer of the application, and reports whether it is a server
// error for which the request is not to blame.
func (b *brokenRequests) note(rc *RequestContext, status int, now time.Time) bool {
	failed := status == http.StatusInternalServerError || status == http.StatusNotImplemented // from 502 on, it is a gateway's
	if !failed && (status < 200 || status >= 400) || !comparable(rc) {
		return false
	}
	b.once.Do(func() {
		b.seed, b.failed, b.worked = maphash.MakeSeed(), map[uint64]*failing{}, map[uint64]struct{}{}
	})
	r := rc.Request
	k := scoring.Shape(b.seed, truncMethod(r.Method), rc.Route+" "+scoring.RequestPath(r.URL), r.URL.RawQuery, string(rc.bodyPrefix),
		scoring.MediaType(r.Header.Get("Content-Type")) == "application/x-www-form-urlencoded")
	b.mu.Lock()
	defer b.mu.Unlock()
	if !failed {
		if _, ok := b.worked[k]; !ok {
			if len(b.worked) >= maxWorked {
				b.old, b.worked = b.worked, map[uint64]struct{}{}
			}
			b.worked[k] = struct{}{}
		}
		return false
	}
	_, lately := b.worked[k]
	_, before := b.old[k]
	return b.others(k, identity.HostNet(rc.Client.IP), now) >= failingHosts || lately || before
}

// comparable reports whether all of a request is known, and not too much. What
// has not been inspected could be anything.
func comparable(rc *RequestContext) bool {
	r, n := rc.Request, int64(len(rc.bodyPrefix))
	switch {
	case len(r.URL.Path)+len(r.URL.RawQuery) > maxCompared || n > maxCompared || rc.bodyErr != nil:
		return false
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
