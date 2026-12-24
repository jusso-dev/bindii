// Package ginadapter adapts the Bindii middleware to Gin. It is a separate
// Go module so the core Bindii module does not depend on Gin.
//
//	b, _ := middleware.New(middleware.Options{UpstreamIsLocal: true})
//	r := gin.New()
//	r.Use(ginadapter.New(b))
package ginadapter

import (
	"bufio"
	"context"
	"net"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/jusso-dev/bindii/pkg/middleware"
)

// New returns Gin middleware that runs the Bindii pipeline. When Bindii
// answers a request itself (for example a block), the Gin chain is aborted.
func New(b *middleware.Bindii) gin.HandlerFunc {
	// The handler chain is built once; per-request state travels in the
	// request context.
	h := b.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := r.Context().Value(stateKey{}).(*state)
		st.called = true
		c := st.c
		c.Request = r
		// Keep Gin's writer type so c.Writer.Status() and friends work,
		// while routing writes through Bindii's observer. The alias is
		// removed before Bindii's request state is released.
		c.Writer = &writer{ResponseWriter: st.orig, w: w}
		defer func() { c.Writer = st.orig }()
		c.Next()
	}))
	return func(c *gin.Context) {
		st := &state{c: c, orig: c.Writer}
		h.ServeHTTP(st.orig, c.Request.WithContext(context.WithValue(c.Request.Context(), stateKey{}, st)))
		if !st.called {
			c.Abort()
		}
	}
}

type stateKey struct{}

type state struct {
	c      *gin.Context
	orig   gin.ResponseWriter
	called bool
}

// writer delegates Gin bookkeeping (Status, Size, Written) to Gin's writer
// and everything that reaches the wire to Bindii's observing writer, so the
// status and size Bindii records match what the client receives.
type writer struct {
	gin.ResponseWriter
	w http.ResponseWriter
}

// WriteHeader only sets Gin's pending status, which a later call may still
// change (c.Status(200), then c.AbortWithStatus(403)).
func (w *writer) WriteHeader(code int) { w.ResponseWriter.WriteHeader(code) }

// commit sends Gin's pending status through Bindii, once.
func (w *writer) commit() {
	if !w.Written() {
		w.w.WriteHeader(w.Status())
	}
}

// WriteHeaderNow commits Gin's pending status through Bindii.
func (w *writer) WriteHeaderNow() {
	w.commit()
	w.ResponseWriter.WriteHeaderNow()
}

// Hijack goes through Bindii so upgrades are observed.
func (w *writer) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.w).Hijack()
}

func (w *writer) Header() http.Header { return w.w.Header() }

func (w *writer) Write(b []byte) (int, error) {
	w.commit()
	return w.w.Write(b)
}

func (w *writer) WriteString(s string) (int, error) { return w.Write([]byte(s)) }

// Flush implements http.Flusher.
func (w *writer) Flush() {
	w.commit()
	_ = http.NewResponseController(w.w).Flush()
}

func (w *writer) Unwrap() http.ResponseWriter { return w.w }
