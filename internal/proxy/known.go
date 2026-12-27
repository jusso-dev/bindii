package proxy

import (
	"hash/maphash"
	"net/http"
	"sync"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// lately is a set that keeps at least the latest n members, and at most twice
// as many.
type lately struct{ cur, old map[uint64]struct{} }

func (l *lately) has(k uint64) bool {
	_, cur := l.cur[k]
	_, old := l.old[k]
	return cur || old
}

func (l *lately) add(k uint64, n int) {
	if _, ok := l.cur[k]; ok {
		return
	}
	if l.cur == nil || len(l.cur) >= n {
		l.cur, l.old = map[uint64]struct{}{}, l.cur
	}
	l.cur[k] = struct{}{}
}

func (l *lately) drop(k uint64) {
	delete(l.cur, k)
	delete(l.old, k)
}

// maxKnown bounds the endpoints remembered, see lately.
const maxKnown = 16384

// knownEndpoints knows which endpoints the application has. An API answers 404
// also for what it does not have there, a language model for example, and that
// is no sign of someone who looks for endpoints.
//
// Only success shows that there is an endpoint. A 400 or a 413 may come before
// anything looks at the path, and a redirect, a 401 or a 403 may be the answer
// to everything, so anyone could make every endpoint known.
type knownEndpoints struct {
	seed maphash.Seed
	mu   sync.Mutex
	set  lately
}

func newKnownEndpoints() *knownEndpoints { return &knownEndpoints{seed: maphash.MakeSeed()} }

// note records an answer of the application, and reports whether it is known to
// have the endpoint.
func (e *knownEndpoints) note(rc *RequestContext, status int) bool {
	var path string
	if ev, ok := rc.Annotations[annotationEvent].(*scoring.Event); ok {
		path = ev.Path
	} else {
		path, _ = scoring.NormalisePath(scoring.RequestPath(rc.Request.URL))
	}
	k := e.key(rc.Route, rc.Request.Method, path)
	e.mu.Lock()
	defer e.mu.Unlock()
	if status >= 200 && status < 300 || status == http.StatusNotModified {
		e.set.add(k, maxKnown)
		return true
	}
	return e.set.has(k)
}

// add records an endpoint of a route (see route.label).
func (e *knownEndpoints) add(route, method, path string) {
	k := e.key(route, method, path)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.set.add(k, maxKnown)
}

// forget is for other upstreams, which have other endpoints.
func (e *knownEndpoints) forget() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.set = lately{}
}

func (e *knownEndpoints) key(route, method, path string) uint64 {
	if method == http.MethodHead {
		method = http.MethodGet
	}
	return maphash.Comparable(e.seed, [3]string{route, truncMethod(method), path})
}
