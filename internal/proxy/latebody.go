package proxy

import (
	"io"
	"sync"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// maxKept is how much of a body without a length is kept.
const maxKept = 16 << 10

// keptBody keeps the start of a body while the application reads it. A body
// without a Content-Length cannot be read before: a client may wait for an
// answer before it sends the rest, as gRPC does. So stages do not see it, but
// what it held is known by the time the application has answered.
type keptBody struct {
	io.ReadCloser
	mu   sync.Mutex // the transport may still read when the handler is done
	kept []byte
	done bool
}

// Read implements io.Reader.
func (b *keptBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.mu.Lock()
		if room := maxKept - len(b.kept); room > 0 && !b.done {
			b.kept = append(b.kept, p[:min(n, room)]...)
		}
		b.mu.Unlock()
	}
	return n, err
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
		rc.late = &keptBody{ReadCloser: r.Body}
		r.Body = rc.late
	}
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
