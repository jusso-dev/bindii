package proxy

import (
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	// bodyIdle is how long a client may take for the next part of a request
	// body, and for all of it unless it keeps up bodyRate.
	bodyIdle = 60 * time.Second
	// bodyRate is in bytes per second. The slowest of modems was faster.
	bodyRate = 1 << 10
)

// errSlowClient ends a request whose body does not get on.
var errSlowClient = errors.New("the client is too slow to send the request body")

// limitBodies replaces the server's limit on the time to read a request with
// one that long uploads and streams can keep to. The server's includes the
// body, however well it gets on. Here only the time counts that is spent
// waiting for the client: at most idle at once, and in all at most idle and
// what the body takes at rate bytes per second. Once the response has begun
// the client may be silent, as it is in a stream while the server talks.
func limitBodies(next http.Handler, idle time.Duration, rate int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
			next.ServeHTTP(w, r)
			return
		}
		b := &timedBody{body: r.Body, rc: http.NewResponseController(w), idle: idle, rate: rate}
		if b.rc.SetReadDeadline(time.Time{}) != nil {
			next.ServeHTTP(w, r) // the server's limit stays
			return
		}
		defer func() {
			b.finish()
			if r.ProtoMajor == 1 {
				// The server reads what is left of a body, up to a limit, to
				// use the connection again. It must not wait for ever.
				_ = b.rc.SetReadDeadline(time.Now().Add(idle))
			}
		}()
		r.Body = b
		next.ServeHTTP(w, r)
	})
}

// timedBody is a request body with a limit on the time spent waiting for it.
type timedBody struct {
	body io.ReadCloser
	rc   *http.ResponseController
	idle time.Duration
	rate int64

	mu     sync.Mutex
	timer  *time.Timer
	waited time.Duration
	n      int64
	free   bool // the response has begun, or the handler is done
	late   bool
}

// Read implements io.Reader.
func (b *timedBody) Read(p []byte) (int, error) {
	start := time.Now()
	if !b.arm() {
		return 0, errSlowClient
	}
	n, err := b.body.Read(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.timer != nil {
		b.timer.Stop()
	}
	b.waited += time.Since(start)
	b.n += int64(n)
	if b.late && err != nil && !errors.Is(err, io.EOF) {
		err = errSlowClient
	}
	return n, err
}

// arm starts the time for one read, and reports false if none is left.
func (b *timedBody) arm() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.free {
		return true
	}
	left := min(b.idle, b.idle+time.Duration(float64(b.n)/float64(b.rate)*float64(time.Second))-b.waited)
	if b.late || left <= 0 {
		b.late = true
		return false
	}
	if b.timer == nil {
		b.timer = time.AfterFunc(left, b.expire)
	} else {
		b.timer.Reset(left)
	}
	return true
}

// expire ends the read under way.
func (b *timedBody) expire() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.free {
		b.late = true
		_ = b.rc.SetReadDeadline(time.Unix(1, 0))
	}
}

// answered lifts the limit: the response has begun.
func (b *timedBody) answered() { b.finish() }

// tooSlow reports that the client was cut off.
func (b *timedBody) tooSlow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.late
}

// finish stops the timer. The connection must not be touched after the
// handler has returned.
func (b *timedBody) finish() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.free = true
	if b.timer != nil {
		b.timer.Stop()
	}
}

// Close implements io.Closer.
func (b *timedBody) Close() error { return b.body.Close() }
