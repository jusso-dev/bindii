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

// maxUnread is the most of a body that net/http reads after the response to
// use the connection again.
const maxUnread = 256 << 10

// limitBodies replaces the server's limit on the time to read a request with
// one that long uploads and streams can keep to. The server's includes the
// body, however well it gets on. Here only the time counts that is spent
// waiting for the client: at most idle at once, and in all at most idle and
// what the body takes at rate bytes per second. Once the response has begun
// the client may be silent, as it is in a stream while the server talks.
//
// In HTTP/1 the response may begin before the body has ended, as in HTTP/2.
// Otherwise net/http would wait for what is left of the body and drop it. The
// request to the application would fail, and with it the response.
func limitBodies(next http.Handler, idle time.Duration, rate int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
			next.ServeHTTP(w, r)
			return
		}
		b := &timedBody{body: r.Body, rc: http.NewResponseController(w), idle: idle, rate: rate, size: r.ContentLength,
			http1: r.ProtoMajor == 1, expects: r.Header.Get("Expect") != ""}
		if b.rc.SetReadDeadline(time.Time{}) != nil {
			next.ServeHTTP(w, r) // the server's limit stays
			return
		}
		if b.http1 {
			_ = b.rc.EnableFullDuplex()
		}
		defer b.finish()
		r.Body = b
		next.ServeHTTP(w, r)
	})
}

// timedBody is a request body with a limit on the time spent waiting for it.
type timedBody struct {
	body    io.ReadCloser
	rc      *http.ResponseController
	idle    time.Duration
	rate    int64
	size    int64 // -1 if the client does not say
	http1   bool
	expects bool // the client waits for "100 Continue"

	mu        sync.Mutex
	timer     *time.Timer
	waited    time.Duration
	n         int64
	free      bool // the response has begun, or the body is closed
	late      bool
	done      bool // the handler has returned
	continued bool // net/http will not send "100 Continue" from now on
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
	b.continued = true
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
		b.cutOff()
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
		b.cutOff()
	}
}

// cutOff ends all reads, also those that closing the body takes. The caller
// holds mu.
func (b *timedBody) cutOff() {
	b.late = true
	_ = b.rc.SetReadDeadline(time.Unix(1, 0))
}

// answered lifts the limit: the response begins. It reports whether so much
// of the body is left that the connection ends with the response.
func (b *timedBody) answered() (last bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lift()
	return b.http1 && b.size-b.n > maxUnread
}

func (b *timedBody) lift() {
	b.free = true
	if b.timer != nil {
		b.timer.Stop()
	}
}

// mayInform reports whether an informational response with this status can be
// sent. The first read of a body sends "100 Continue" to a client that waits
// for it, and net/http does not keep that apart from another one.
func (b *timedBody) mayInform(status int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if status == http.StatusContinue {
		b.continued = true // sending it stops net/http from doing so
	}
	return !b.http1 || !b.expects || b.continued
}

// tooSlow reports that the client was cut off.
func (b *timedBody) tooSlow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.late
}

// Close implements io.Closer. In HTTP/1 it waits for a read under way, and
// then reads up to maxUnread. Neither must take for ever, and no deadline must
// be left: when the body has ended, net/http reads on to see whether the
// client goes away, and would take it for that.
func (b *timedBody) Close() error {
	b.closing(time.Now().Add(b.idle))
	err := b.body.Close()
	b.closing(time.Time{})
	return err
}

func (b *timedBody) closing(deadline time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lift()
	if b.http1 && !b.late && !b.done {
		_ = b.rc.SetReadDeadline(deadline)
	}
}

// finish is called when the handler has returned. The server closes the body
// now, and sets a new deadline for the next request. Nothing else must touch
// the connection.
func (b *timedBody) finish() {
	b.closing(time.Now().Add(b.idle))
	b.mu.Lock()
	defer b.mu.Unlock()
	b.done = true
}
