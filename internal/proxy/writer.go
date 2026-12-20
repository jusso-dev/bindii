package proxy

import (
	"bufio"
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
}

// Header implements http.ResponseWriter.
func (rw *respWriter) Header() http.Header { return rw.w.Header() }

// WriteHeader implements http.ResponseWriter.
func (rw *respWriter) WriteHeader(code int) {
	if !rw.wroteHeader && code >= 200 {
		rw.status = code
		rw.wroteHeader = true
	} else if !rw.wroteHeader && code == http.StatusSwitchingProtocols {
		rw.status = code
	}
	rw.w.WriteHeader(code)
}

// Write implements http.ResponseWriter.
func (rw *respWriter) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.wroteHeader = true
		if rw.status == 0 {
			rw.status = http.StatusOK
		}
	}
	n, err := rw.w.Write(b)
	rw.bytes += int64(n)
	return n, err
}

// Flush implements http.Flusher.
func (rw *respWriter) Flush() {
	if !rw.wroteHeader {
		rw.wroteHeader = true
		if rw.status == 0 {
			rw.status = http.StatusOK
		}
	}
	_ = http.NewResponseController(rw.w).Flush()
}

// FlushError lets http.ResponseController report flush errors.
func (rw *respWriter) FlushError() error {
	if !rw.wroteHeader {
		rw.wroteHeader = true
		if rw.status == 0 {
			rw.status = http.StatusOK
		}
	}
	return http.NewResponseController(rw.w).Flush()
}

// Hijack implements http.Hijacker.
func (rw *respWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(rw.w).Hijack()
	if err == nil {
		rw.hijacked = true
		if rw.status == 0 {
			rw.status = http.StatusSwitchingProtocols
		}
	}
	return c, brw, err
}

// ReadFrom implements io.ReaderFrom so sendfile and splice still apply.
func (rw *respWriter) ReadFrom(src io.Reader) (int64, error) {
	if !rw.wroteHeader {
		rw.wroteHeader = true
		if rw.status == 0 {
			rw.status = http.StatusOK
		}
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
