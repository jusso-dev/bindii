package proxy

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
)

// bodySource is a request body of which a prefix has been read for
// inspection. It can be sent again from the start while no more than the
// prefix has been used, which lets the transport try another connection when
// the one it picked turns out to be closed. It returns a connection to its
// pool an instant before it is done with it, so without this, a client that
// goes away in that instant fails the next request on the connection.
type bodySource struct {
	prefix []byte
	rest   io.ReadCloser

	mu      sync.Mutex
	current *replayBody // the only one that may read
	reading bool        // from rest
	used    bool        // something of rest is gone
}

// replayBody reads a bodySource from the start.
type replayBody struct {
	src *bodySource
	off int
}

func newBodySource(prefix []byte, rest io.ReadCloser) *bodySource {
	s := &bodySource{prefix: prefix, rest: rest}
	s.current = &replayBody{src: s}
	return s
}

var errBodyUsed = errors.New("the connection to the upstream was lost, and the request body cannot be sent again")

// canResend lets the transport send the body of an outbound request again if
// nothing of the request had been sent. This is never set on the request a
// handler sees: an application that embeds Bindii may replace the body and
// send the request on.
//
// The transport also repeats any request with an Idempotency-Key, on one
// connection after another, even if the upstream has read it. Any client can
// send that header. The transport only knows it by its canonical name, so
// the request is passed on with the name in lower case, which means the same.
func canResend(out *http.Request) {
	for _, k := range []string{"Idempotency-Key", "X-Idempotency-Key"} {
		if v, ok := out.Header[k]; ok {
			delete(out.Header, k)
			out.Header[strings.ToLower(k)] = v
		}
	}
	if b, ok := out.Body.(*replayBody); ok {
		out.GetBody = b.src.again
	}
}

// again returns the body from the start, and ends the one before.
func (s *bodySource) again() (io.ReadCloser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used || s.reading {
		return nil, errBodyUsed
	}
	s.current = &replayBody{src: s}
	return s.current, nil
}

// finish ends every reader: the transport may still be sending the body when
// the request has been answered, and the server takes the client's back. A
// read under way is left to the server. Closing the body would wait for it,
// and so for the client.
func (s *bodySource) finish() {
	s.mu.Lock()
	s.current = nil
	s.mu.Unlock()
}

func (b *replayBody) Read(p []byte) (int, error) {
	s := b.src
	s.mu.Lock()
	if s.current != b {
		s.mu.Unlock()
		return 0, http.ErrBodyReadAfterClose
	}
	if b.off < len(s.prefix) {
		n := copy(p, s.prefix[b.off:])
		b.off += n
		s.mu.Unlock()
		return n, nil
	}
	s.reading = true
	s.mu.Unlock()
	n, err := s.rest.Read(p)
	s.mu.Lock()
	s.reading = false
	s.used = s.used || n > 0 || err != nil && err != io.EOF //nolint:errorlint // readers return io.EOF itself
	s.mu.Unlock()
	return n, err
}

// Close ends this reader. The client's body is only closed once it is in
// use: the transport closes a body before it asks for it again, and the
// server closes the client's in any case.
func (b *replayBody) Close() error {
	s := b.src
	s.mu.Lock()
	inUse := s.used || s.reading
	if s.current == b {
		s.current = nil
	}
	s.mu.Unlock()
	if inUse {
		return s.rest.Close()
	}
	return nil
}
