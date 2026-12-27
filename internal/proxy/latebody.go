package proxy

import (
	"errors"
	"io"
	"sync"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// maxKept is how much of a body without a length is kept, unless
// max_request_body_inspect is less.
const maxKept = 64 << 10

// keptBody keeps the start of a body while the application reads it. A body
// without a Content-Length cannot be read before: a client may wait for an
// answer before it sends the rest, as gRPC does. So stages do not see it, but
// what it held is known by the time the application has answered.
type keptBody struct {
	io.ReadCloser
	max   int
	mu    sync.Mutex // the transport may still read when the handler is done
	kept  []byte
	n     int64
	ended bool // it has been read to its end
	done  bool
}

// Read implements io.Reader.
func (b *keptBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - len(b.kept); n > 0 && room > 0 && !b.done {
		b.kept = append(b.kept, p[:min(n, room)]...)
	}
	b.n += int64(n)
	b.ended = b.ended || errors.Is(err, io.EOF)
	return n, err
}

// whole reports whether all of the body has been kept.
func (b *keptBody) whole() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ended && b.n == int64(len(b.kept))
}

// take returns what has been kept, and ends that.
func (b *keptBody) take() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.done = true
	return b.kept
}

// keepBody starts to keep the body of a request without a length.
func (rc *RequestContext) keepBody() {
	if r := rc.Request; r != nil && r.ContentLength < 0 && r.Body != nil && rc.maxBody > 0 && rc.late == nil {
		rc.late = &keptBody{ReadCloser: r.Body, max: int(min(maxKept, rc.maxBody))}
		r.Body = rc.late
	}
}

// bodyCut reports whether the body was longer than what is known of it.
func (rc *RequestContext) bodyCut() bool {
	switch n := int64(len(rc.bodyPrefix)); {
	case rc.late != nil:
		return !rc.late.whole()
	default:
		return rc.bodyRead && rc.Request.ContentLength > n
	}
}

// completeEvent adds the answer to an event, and what is only worth a look when
// it is there.
func (rc *RequestContext) completeEvent(ev *scoring.Event) {
	ev.SetStatus(rc.Response.Status)
	ev.SearchGuess(rc.Request.URL.RawQuery, rc.bodyPrefix, rc.bodyCut())
	ev.SetAnswer(rc.Response.Type, rc.Response.Location)
	ev.Took = rc.Response.answered
	ev.Broken, ev.Worked, ev.Known, ev.Had = rc.Response.Broken, rc.Response.Worked, rc.Response.Known, rc.Response.Had
	ev.RespBytes = rc.Response.Bytes
	ev.ByBindii = !rc.FromApp // without scoring, nobody has said so
}

// useKeptBody completes what observers get to know with what the body held.
func (rc *RequestContext) useKeptBody() {
	if rc.late == nil || rc.bodyRead {
		return
	}
	rc.bodyPrefix = rc.late.take()
	if ev, ok := rc.annotations[annotationEvent].(*scoring.Event); ok && len(rc.bodyPrefix) > 0 {
		ev.SetText(scoring.RequestPath(rc.Request.URL), rc.Request.URL.RawQuery, rc.bodyPrefix)
	}
}
