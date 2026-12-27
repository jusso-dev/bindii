package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

// respWriter observes status and size while passing everything through. It
// keeps streaming (Flusher), WebSocket upgrades (Hijacker) and sendfile
// (io.ReaderFrom) working, and supports http.ResponseController via Unwrap.
type respWriter struct {
	w           http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
	// began is when the response did, by the clock now: the client knows the
	// status since.
	began time.Time
	now   func() time.Time
	// contentType and location are what the header said then.
	contentType, location string
	hijacked              bool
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
	cut     atomic.Bool // the stream was ended
	// pending watches whether the client reads the response.
	pending pendingWrite
}

var errCut = errors.New("the response was cut off")

// lasts notes that the response is one of the streams, on a connection that the
// application has taken over if there is one.
func (rw *respWriter) lasts(conn net.Conn, end func()) {
	if rw.streams != nil && rw.stream == nil && rw.rc.FromApp {
		rw.stream = rw.streams.add(rw.rc, conn, end)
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
	if rw.now != nil {
		rw.began = rw.now()
	}
	if rw.status == 0 {
		rw.status = status
	}
	rw.contentType, rw.location = rw.w.Header().Get("Content-Type"), rw.w.Header().Get("Location")
	if isStream(rw.contentType) {
		rw.lasts(nil, func() {
			rw.cut.Store(true) // not every writer has deadlines
			cutOff(rw.w)
		})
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
	if rw.cut.Load() {
		return 0, errCut
	}
	rw.pending.begin()
	n, err := rw.w.Write(b)
	rw.pending.end()
	rw.bytes += int64(n)
	return n, err
}

// Flush implements http.Flusher.
func (rw *respWriter) Flush() {
	_ = rw.FlushError()
}

// FlushError lets http.ResponseController report flush errors.
func (rw *respWriter) FlushError() error {
	if !rw.wroteHeader {
		rw.begin(http.StatusOK)
	}
	if rw.cut.Load() {
		return errCut
	}
	rw.pending.begin()
	defer rw.pending.end()
	return http.NewResponseController(rw.w).Flush()
}

// Hijack implements http.Hijacker.
func (rw *respWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(rw.w).Hijack()
	if err == nil {
		rw.hijacked = true
		raw := underTLS(c)
		rw.lasts(raw, func() { _ = raw.Close() })
		if rw.status == 0 {
			rw.status = http.StatusSwitchingProtocols
		}
	}
	return c, brw, err
}

// ReadFrom implements io.ReaderFrom so sendfile and splice still apply. It goes
// in parts, so that it can be seen whether the client reads.
func (rw *respWriter) ReadFrom(src io.Reader) (n int64, err error) {
	rf, ok := rw.w.(io.ReaderFrom)
	if !ok || rw.pending.s != nil {
		return io.Copy(writerOnly{rw}, src)
	}
	if !rw.wroteHeader {
		rw.begin(http.StatusOK)
	}
	// The system can only copy from a file, or from one with a limit.
	part := &io.LimitedReader{R: src}
	limit, limited := src.(*io.LimitedReader)
	if limited {
		part.R = limit.R
	}
	if !isFile(part.R) { // the application may take its time
		part.R = untimed{part.R, &rw.pending}
	}
	for {
		want := int64(partSize)
		if limited {
			want = min(want, limit.N)
		}
		if want <= 0 {
			return n, nil
		}
		if rw.cut.Load() {
			return n, errCut
		}
		part.N = want
		rw.pending.begin()
		m, err := rf.ReadFrom(part)
		rw.pending.end()
		n, rw.bytes = n+m, rw.bytes+m
		if limited {
			limit.N -= m
		}
		if err != nil || m < want {
			return n, err
		}
	}
}

// untimed is a source for a response. While it is waited for, nobody waits for
// the client.
type untimed struct {
	io.Reader
	p *pendingWrite
}

func (u untimed) Read(b []byte) (int, error) {
	u.p.end()
	defer u.p.begin()
	return u.Reader.Read(b)
}

// isFile reports a file that the system can copy by itself.
func isFile(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode().IsRegular()
}

// partSize is how much ReadFrom sends at once.
const partSize = 128 << 10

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
