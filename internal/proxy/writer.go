package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
)

// respWriter observes status and size while passing everything through. It
// keeps streaming (Flusher), WebSocket upgrades (Hijacker) and sendfile
// (io.ReaderFrom) working, and supports http.ResponseController via Unwrap.
type respWriter struct {
	w           http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
	hijacked    bool
	// client, if set, ends when the client is gone for good, and unseen
	// reports that it was when the response began.
	client context.Context
	unseen bool
	// body, if set, is told that the response begins.
	body *timedBody
	// http10 reports that the client speaks HTTP/1.0, which has no
	// informational responses. Bindii asks the application in HTTP/1.1, so
	// there can be some.
	http10 bool
	// streams, if set, are told of a response that goes on for as long as it
	// likes, which is stream then.
	streams *streams
	rc      *RequestContext
	stream  *stream
}

// lasts notes that the response is one of the streams, and how to end it.
func (rw *respWriter) lasts(end func()) {
	if rw.streams != nil && rw.stream == nil && rw.rc.FromApp {
		rw.stream = rw.streams.add(rw.rc, end)
	}
}

// begin notes that the response begins, with this status unless one is set.
func (rw *respWriter) begin(status int) {
	// The context ends as well when a slow client is cut off, but that one
	// can read the response.
	rw.unseen = rw.clientGone() && (rw.body == nil || !rw.body.tooSlow())
	if rw.body != nil && rw.body.answered() {
		rw.w.Header().Set("Connection", "close")
	}
	rw.wroteHeader = true
	if rw.status == 0 {
		rw.status = status
	}
	if isStream(rw.w.Header().Get("Content-Type")) {
		rw.lasts(func() { cutOff(rw.w) })
	}
}

func (rw *respWriter) clientGone() bool {
	return rw.client != nil && errors.Is(rw.client.Err(), context.Canceled)
}

// nobodySaw reports that the client was gone before there was a response.
func (rw *respWriter) nobodySaw() bool {
	return rw.unseen || !rw.wroteHeader && !rw.hijacked && rw.clientGone()
}

// Header implements http.ResponseWriter.
func (rw *respWriter) Header() http.Header { return rw.w.Header() }

// WriteHeader implements http.ResponseWriter.
func (rw *respWriter) WriteHeader(code int) {
	if !rw.wroteHeader && code >= 200 {
		rw.status = 0 // it may be that of an informational response
		rw.begin(code)
	} else if !rw.wroteHeader && code == http.StatusSwitchingProtocols {
		rw.status = code
	} else if code < 200 && (rw.http10 || rw.body != nil && !rw.body.mayInform(code)) {
		return // a hint, which the client can do without
	}
	rw.w.WriteHeader(code)
}

// Write implements http.ResponseWriter.
func (rw *respWriter) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.begin(http.StatusOK)
	}
	n, err := rw.w.Write(b)
	rw.bytes += int64(n)
	return n, err
}

// Flush implements http.Flusher.
func (rw *respWriter) Flush() {
	if !rw.wroteHeader {
		rw.begin(http.StatusOK)
	}
	_ = http.NewResponseController(rw.w).Flush()
}

// FlushError lets http.ResponseController report flush errors.
func (rw *respWriter) FlushError() error {
	if !rw.wroteHeader {
		rw.begin(http.StatusOK)
	}
	return http.NewResponseController(rw.w).Flush()
}

// Hijack implements http.Hijacker.
func (rw *respWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(rw.w).Hijack()
	if err == nil {
		rw.hijacked = true
		rw.lasts(func() { hangUp(c) })
		if rw.status == 0 {
			rw.status = http.StatusSwitchingProtocols
		}
	}
	return c, brw, err
}

// ReadFrom implements io.ReaderFrom so sendfile and splice still apply.
func (rw *respWriter) ReadFrom(src io.Reader) (int64, error) {
	if !rw.wroteHeader {
		rw.begin(http.StatusOK)
	}
	var n int64
	var err error
	if rf, ok := rw.w.(io.ReaderFrom); ok {
		n, err = rf.ReadFrom(src)
	} else {
		n, err = io.Copy(writerOnly{rw.w}, src)
	}
	rw.bytes += n
	return n, err
}

// Unwrap supports http.ResponseController.
func (rw *respWriter) Unwrap() http.ResponseWriter { return rw.w }

// finalStatus returns the status sent, consulting the wrapped writer when
// a framework wrote the header directly (for example gin's WriteHeaderNow).
func (rw *respWriter) finalStatus() int {
	if rw.status != 0 {
		return rw.status
	}
	if s, ok := rw.w.(interface{ Status() int }); ok {
		if st := s.Status(); st != 0 {
			return st
		}
	}
	return http.StatusOK
}

type writerOnly struct{ io.Writer }
