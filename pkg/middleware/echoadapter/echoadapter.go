// Package echoadapter adapts the Bindii middleware to Echo. It is a
// separate Go module so the core Bindii module does not depend on Echo.
//
//	b, _ := middleware.New(middleware.Options{UpstreamIsLocal: true})
//	e := echo.New()
//	e.Use(echoadapter.New(b))
//
// Use it before other middleware. A handler's error is turned into its
// response inside Bindii, which records the status, so middleware around
// Bindii sees no error.
package echoadapter

import (
	"context"
	"net/http"

	"github.com/labstack/echo/v4"

	"github.com/jusso-dev/bindii/pkg/middleware"
)

// New returns Echo middleware that runs the Bindii pipeline.
func New(b *middleware.Bindii) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		// The handler chain is built once per route chain; per-request
		// state travels in the request context.
		h := b.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			st := r.Context().Value(stateKey{}).(*state)
			st.cm.passthrough = true // Echo's Response does its own bookkeeping
			c := st.c
			c.SetRequest(r)
			res := c.Response()
			orig := res.Writer
			res.Writer = w
			defer func() { res.Writer = orig }()
			if err := next(c); err != nil {
				// Render the error inside the observed writer so the status
				// Bindii records matches what the client gets.
				c.Error(err)
			}
		}))
		return func(c echo.Context) error {
			res := c.Response()
			st := &state{c: c, cm: &committer{res: res, w: res.Writer}}
			req := c.Request()
			h.ServeHTTP(st.cm, req.WithContext(context.WithValue(req.Context(), stateKey{}, st)))
			return nil
		}
	}
}

type stateKey struct{}

type state struct {
	c  echo.Context
	cm *committer
}

// committer writes to Echo's underlying writer while keeping Echo's
// Response status and Committed flag in step, so responses written by
// Bindii itself (for example a block) are visible to Echo's logger and
// outer middleware.
type committer struct {
	res *echo.Response
	w   http.ResponseWriter // Echo's original writer, captured before the swap
	// passthrough is set once the request reaches Echo's handler chain.
	// Writes then arrive through echo.Response, which already updates
	// Status, Committed and Size, so the committer only forwards bytes.
	passthrough bool
}

func (c *committer) Header() http.Header { return c.w.Header() }

func (c *committer) WriteHeader(code int) {
	if !c.passthrough && !c.res.Committed {
		c.res.Status = code
		c.res.Committed = true
	}
	c.w.WriteHeader(code)
}

func (c *committer) Write(b []byte) (int, error) {
	if c.passthrough {
		return c.w.Write(b)
	}
	if !c.res.Committed {
		c.WriteHeader(http.StatusOK)
	}
	n, err := c.w.Write(b)
	c.res.Size += int64(n)
	return n, err
}

func (c *committer) Flush() { _ = http.NewResponseController(c.w).Flush() }

func (c *committer) Unwrap() http.ResponseWriter { return c.w }
