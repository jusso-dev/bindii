package proxy

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

const (
	// brokenAfter is how many errors in a row, from anyone, an endpoint
	// answers with before it is taken to be broken.
	brokenAfter = 5
	// brokenFor is how long that holds without another.
	brokenFor = time.Minute
	// maxBroken bounds the endpoints remembered.
	maxBroken = 1024
)

// brokenEndpoints knows the endpoints that answer whatever they are asked with
// a server error. That says nothing about the request, so nobody can learn
// from it, and those who go on asking are visitors of a page that needs the
// endpoint.
type brokenEndpoints struct {
	n  atomic.Int64 // len(m), so that nothing has to be done while all is well
	mu sync.Mutex
	m  map[string]*errorRun
}

type errorRun struct {
	n    int
	last time.Time
}

// note records an answer of the application, and reports whether it is an error
// of an endpoint that has nothing else to say.
func (b *brokenEndpoints) note(r *http.Request, status int, now time.Time) bool {
	failed := status >= 500
	if !failed && b.n.Load() == 0 || status == 0 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests {
		return false
	}
	path, _ := scoring.NormalisePath(scoring.RequestPath(r.URL))
	key := truncMethod(r.Method) + " " + truncHost(r.Host) + path
	b.mu.Lock()
	defer b.mu.Unlock()
	defer func() { b.n.Store(int64(len(b.m))) }()
	if !failed {
		delete(b.m, key)
		return false
	}
	run := b.m[key]
	if run == nil {
		if b.m == nil || len(b.m) >= maxBroken {
			b.m = map[string]*errorRun{}
		}
		run = &errorRun{}
		b.m[key] = run
	}
	if now.Sub(run.last) > brokenFor {
		run.n = 0
	}
	run.n++
	run.last = now
	return run.n > brokenAfter
}
