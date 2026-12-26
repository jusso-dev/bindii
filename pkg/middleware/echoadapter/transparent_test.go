package echoadapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"

	"github.com/jusso-dev/bindii/internal/modeltest"
	"github.com/jusso-dev/bindii/pkg/middleware"
)

// step is something an Echo handler may do with its context.
type step struct {
	name string
	do   func(c echo.Context) error
}

var steps = []step{
	{"header", func(c echo.Context) error { c.Response().Header().Set("X-A", "1"); return nil }},
	{"add header", func(c echo.Context) error { c.Response().Header().Add("X-B", "2"); return nil }},
	{"cookie", func(c echo.Context) error { c.SetCookie(&http.Cookie{Name: "s", Value: "v"}); return nil }},
	{"string", func(c echo.Context) error { return c.String(200, "hello") }},
	{"json 422", func(c echo.Context) error { return c.JSON(422, map[string]int{"a": 1}) }},
	{"blob without type", func(c echo.Context) error { return c.Blob(200, "", []byte("<html>x")) }},
	{"write", func(c echo.Context) error { _, err := c.Response().Write([]byte("raw")); return err }},
	{"copy", func(c echo.Context) error {
		_, err := io.Copy(c.Response(), strings.NewReader(strings.Repeat("z", 5000)))
		return err
	}},
	{"stream", func(c echo.Context) error { return c.Stream(206, "text/plain", strings.NewReader("part")) }},
	{"write header", func(c echo.Context) error { c.Response().WriteHeader(503); return nil }},
	{"no content", func(c echo.Context) error { return c.NoContent(204) }},
	{"redirect", func(c echo.Context) error { return c.Redirect(302, "/next") }},
	{"http error", func(echo.Context) error { return echo.NewHTTPError(409, "conflict") }},
	{"error", func(echo.Context) error { return errors.New("boom") }},
	{"read body", func(c echo.Context) error {
		b, err := io.ReadAll(c.Request().Body)
		c.Response().Header().Set("X-Len", fmt.Sprint(len(b)))
		return err
	}},
	{"flush", func(c echo.Context) error {
		if c.Response().Committed {
			c.Response().Flush()
		}
		return nil
	}},
}

// TestEchoIsTransparent runs random handlers with and without Bindii. The
// client must get the same response, and Echo's own view of it, which logging
// middleware uses, must be the same.
func TestEchoIsTransparent(t *testing.T) {
	b, err := middleware.New(middleware.Options{Logger: slog.New(slog.DiscardHandler), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close(context.Background()) }()
	var program []step
	view := make(chan string, 1)
	build := func(with bool) *httptest.Server {
		e := echo.New()
		e.Use(func(next echo.HandlerFunc) echo.HandlerFunc { // like a logger, outside
			return func(c echo.Context) error {
				if err := next(c); err != nil {
					c.Error(err)
				}
				r := c.Response()
				view <- fmt.Sprintf("status %d, size %d, committed %v", r.Status, r.Size, r.Committed)
				return nil
			}
		})
		if with {
			e.Use(New(b))
		}
		e.Any("/x", func(c echo.Context) error {
			for _, s := range program {
				if err := s.do(c); err != nil {
					return err
				}
			}
			return nil
		})
		srv := httptest.NewServer(e)
		t.Cleanup(srv.Close)
		return srv
	}
	plain, wrapped := build(false), build(true)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(srv *httptest.Server, method, path string) string {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("body"))
		// A handler that writes more than it declared makes the server close
		// the connection unannounced. This, which is not sent, lets the client
		// repeat a POST that was about to use it.
		req.Header["Idempotency-Key"] = nil
		resp, err := client.Do(req)
		if err != nil {
			return err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		var hs []string
		for k, v := range resp.Header {
			if k != "Date" {
				hs = append(hs, fmt.Sprintf("%s=%q", k, v))
			}
		}
		slices.Sort(hs)
		return fmt.Sprintf("%d %d bytes %.40q %v %v | echo: %s", resp.StatusCode, len(body), body, resp.TransferEncoding, hs, <-view)
	}
	first, end := modeltest.Seeds(t, 3000)
	for seed := first; seed < end; seed++ {
		r := rand.New(rand.NewPCG(uint64(seed), 13)) // #nosec G404 -- repeatable test input
		program = nil
		var names []string
		for range r.IntN(6) {
			s := steps[r.IntN(len(steps))]
			program = append(program, s)
			names = append(names, s.name)
		}
		method := []string{"GET", "POST", "HEAD"}[r.IntN(3)]
		path := "/x"
		if r.IntN(20) == 0 {
			path = "/unknown"
		}
		if a, w := get(plain, method, path), get(wrapped, method, path); a != w {
			t.Fatalf("seed %d, %s %s: %s\nwithout: %s\nwith:    %s", seed, method, path, strings.Join(names, ", "), a, w)
		}
	}
}
