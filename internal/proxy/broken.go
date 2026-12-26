package proxy

import (
	"net/http"
	"net/netip"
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
	// maxFailing bounds the requests remembered, and maxFailingHosts the
	// hosts of each.
	maxFailing      = 4096
	maxFailingHosts = 8
)

// brokenRequests knows the requests that end in a server error whoever sends
// them, as those of a page do whose backend is down. Such an answer says
// nothing about the one who asks, and nobody can learn from it.
//
// Whoever attacks an endpoint gets errors as well, but for requests that nobody
// else has sent. Neither an address nor a fingerprint vouches for itself, and
// the first to send something is not let off.
type brokenRequests struct {
	mu sync.Mutex
	m  map[failingKey]*failing
}

// failingKey is what was asked for, whatever numbers and ids are in it.
type failingKey struct {
	method, route string
	payload       uint64
}

type failing struct {
	last  time.Time
	hosts []failedFor
}

type failedFor struct {
	host netip.Prefix
	key  string // the correlation key
}

// note records an answer of the application, and reports whether it is an error
// that others get for the same request.
func (b *brokenRequests) note(rc *RequestContext, status int, now time.Time) bool {
	ev, ok := rc.Annotations[annotationEvent].(*scoring.Event)
	if !ok || status != http.StatusInternalServerError && status != http.StatusNotImplemented { // from 502 on, it is a gateway's
		return false
	}
	k := failingKey{truncMethod(rc.Request.Method), rc.Route, ev.PayloadHash}
	me := failedFor{identity.HostNet(rc.Client.IP), rc.Client.CorrelationKey}
	b.mu.Lock()
	defer b.mu.Unlock()
	f := b.m[k]
	if f == nil || now.Sub(f.last) > failingFor {
		if f == nil && len(b.m) >= maxFailing {
			for k := range b.m { // any, as the order is random
				delete(b.m, k)
				break
			}
		}
		if b.m == nil {
			b.m = map[failingKey]*failing{}
		}
		f = &failing{}
		b.m[k] = f
	}
	f.last = now
	others, unlike, known := 0, false, false
	for _, x := range f.hosts {
		if x.host == me.host {
			known = true
			continue
		}
		others++
		unlike = unlike || x.key != me.key
	}
	if !known {
		if len(f.hosts) >= maxFailingHosts {
			f.hosts = f.hosts[1:]
		}
		f.hosts = append(f.hosts, me)
	}
	return others >= failingHosts && unlike
}
