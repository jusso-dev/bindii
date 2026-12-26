package proxy

import (
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

const (
	// brokenAfter is how many errors in a row others have to have had from an
	// endpoint before it is taken to be broken.
	brokenAfter = 5
	// brokenHosts is how many others.
	brokenHosts = 2
	// brokenFor is how long the endpoint has to have failed everyone, and how
	// long that is remembered without another error.
	brokenFor = time.Minute
	// maxBroken bounds the endpoints remembered, and maxFailing the hosts of
	// each.
	maxBroken  = 1024
	maxFailing = 16
)

// brokenEndpoints knows the endpoints that answer whatever they are asked with
// a server error. That says nothing about the request, so nobody can learn
// from it, and those who go on asking are visitors of a page that needs the
// endpoint.
//
// Whoever attacks an endpoint gets errors in a row as well. So neither an
// address nor a fingerprint vouches for itself: what counts is that others
// fare no better.
type brokenEndpoints struct {
	n  atomic.Int64 // len(m), so that nothing has to be done while all is well
	mu sync.Mutex
	m  map[string]*errorRun
}

// errorRun is a run of errors without an answer to anyone in between.
type errorRun struct {
	since, last time.Time
	hosts       map[netip.Prefix]*failing
}

type failing struct {
	n   int
	key string // the last correlation key
}

// note records an answer of the application, and reports whether it is an error
// of an endpoint that has nothing else to say.
func (b *brokenEndpoints) note(rc *RequestContext, status int, now time.Time) bool {
	failed := status >= 500
	if !failed && b.n.Load() == 0 || status == 0 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests {
		return false
	}
	// The route, and not the Host header, which can be anything.
	path, _ := scoring.NormalisePath(scoring.RequestPath(rc.Request.URL))
	endpoint := truncMethod(rc.Request.Method) + " " + rc.Route + " " + path
	b.mu.Lock()
	defer b.mu.Unlock()
	defer func() { b.n.Store(int64(len(b.m))) }()
	if !failed {
		delete(b.m, endpoint)
		return false
	}
	run := b.m[endpoint]
	if run == nil || now.Sub(run.last) > brokenFor {
		if b.m == nil || run == nil && len(b.m) >= maxBroken {
			b.m = map[string]*errorRun{}
		}
		run = &errorRun{since: now, hosts: map[netip.Prefix]*failing{}}
		b.m[endpoint] = run
	}
	run.last = now
	host := identity.HostNet(rc.Client.IP)
	f := run.hosts[host]
	if f == nil && len(run.hosts) < maxFailing {
		f = &failing{}
		run.hosts[host] = f
	}
	if f != nil {
		f.n++
		f.key = rc.Client.CorrelationKey
	}
	if now.Sub(run.since) < brokenFor {
		return false
	}
	hosts, errs, unlike := 0, 0, false
	for h, o := range run.hosts {
		if h != host {
			hosts++
			errs += o.n
			unlike = unlike || o.key != rc.Client.CorrelationKey
		}
	}
	return hosts >= brokenHosts && errs >= brokenAfter && unlike
}
