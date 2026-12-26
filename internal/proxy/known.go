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

// maxKnown bounds the endpoints remembered, see lately.
const maxKnown = 16384

// knownEndpoints knows which endpoints the application has. An API answers 404
// also for what it does not have there, a language model for example, and that
// is no sign of someone who looks for endpoints.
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
	switch status {
	case http.StatusBadRequest, http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		// It has looked at what was sent.
	default:
		if status < 200 || status >= 300 {
			// A redirect, a 401 or a 403 may be the answer to everything.
			k := e.key(rc.Request.Method, path)
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.set.has(k)
		}
	}
	e.add(rc.Request.Method, path)
	return true
}

func (e *knownEndpoints) add(method, path string) {
	k := e.key(method, path)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.set.add(k, maxKnown)
}

func (e *knownEndpoints) key(method, path string) uint64 {
	if method == http.MethodHead {
		method = http.MethodGet
	}
	return maphash.Comparable(e.seed, [2]string{truncMethod(method), path})
}
