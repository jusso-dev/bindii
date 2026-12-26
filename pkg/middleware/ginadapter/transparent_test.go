package ginadapter

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/jusso-dev/bindii/internal/modeltest"
	"github.com/jusso-dev/bindii/pkg/middleware"
)

// step is something a Gin handler may do with its context.
type step struct {
	name string
	do   func(c *gin.Context)
}

var steps = []step{
	{"status 201", func(c *gin.Context) { c.Status(201) }},
	{"status 404", func(c *gin.Context) { c.Status(404) }},
	{"header", func(c *gin.Context) { c.Header("X-A", "1") }},
	{"add header", func(c *gin.Context) { c.Writer.Header().Add("X-B", "2") }},
	{"cookie", func(c *gin.Context) { c.SetCookie("s", "v", 60, "/", "", true, true) }},
	{"string", func(c *gin.Context) { c.String(200, "hello %d", 1) }},
	{"json 422", func(c *gin.Context) { c.JSON(422, gin.H{"a": 1}) }},
	{"data without type", func(c *gin.Context) { c.Data(200, "", []byte("<html>x")) }},
	{"write", func(c *gin.Context) { _, _ = c.Writer.Write([]byte("raw")) }},
	{"write string", func(c *gin.Context) { _, _ = c.Writer.WriteString("text") }},
	{"copy", func(c *gin.Context) { _, _ = io.Copy(c.Writer, strings.NewReader(strings.Repeat("z", 5000))) }},
	{"flush", func(c *gin.Context) { c.Writer.Flush() }},
	{"commit", func(c *gin.Context) { c.Writer.WriteHeaderNow() }},
	{"write header", func(c *gin.Context) { c.Writer.WriteHeader(503) }},
	{"no content", func(c *gin.Context) { c.Status(204) }},
	{"redirect", func(c *gin.Context) { c.Redirect(302, "/next") }},
	{"abort", func(c *gin.Context) { c.Abort() }},
	{"abort 403", func(c *gin.Context) { c.AbortWithStatus(403) }},
	{"abort json", func(c *gin.Context) { c.AbortWithStatusJSON(409, gin.H{"e": "x"}) }},
	{"read body", func(c *gin.Context) { b, _ := io.ReadAll(c.Request.Body); c.Header("X-Len", fmt.Sprint(len(b))) }},
	{"error", func(c *gin.Context) { _ = c.Error(io.ErrUnexpectedEOF) }},
	{"next", func(c *gin.Context) { c.Next() }},
}

// TestGinIsTransparent runs random handlers with and without Bindii. The
// client must get the same response, and Gin's own view of it, which logging
// and metrics middleware use, must be the same.
func TestGinIsTransparent(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	b, err := middleware.New(middleware.Options{Logger: slog.New(slog.DiscardHandler), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close(context.Background()) }()
	var program [][]step
	view := make(chan string, 1)
	build := func(with bool) *httptest.Server {
		r := gin.New()
		r.Use(func(c *gin.Context) { // like a logger, outside
			c.Next()
			view <- fmt.Sprintf("status %d, size %d, written %v, aborted %v, errors %d", c.Writer.Status(), c.Writer.Size(), c.Writer.Written(), c.IsAborted(), len(c.Errors))
		})
		if with {
			r.Use(New(b))
		}
		var hs []gin.HandlerFunc
		for i := range 2 {
			hs = append(hs, func(c *gin.Context) {
				for _, s := range program[i] {
					s.do(c)
				}
			})
		}
		r.Any("/x", hs...)
		srv := httptest.NewServer(r)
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
		return fmt.Sprintf("%d %d bytes %.40q %v %v | gin: %s", resp.StatusCode, len(body), body, resp.TransferEncoding, hs, <-view)
	}
	first, end := modeltest.Seeds(t, 3000)
	for seed := first; seed < end; seed++ {
		r := rand.New(rand.NewPCG(uint64(seed), 13)) // #nosec G404 -- repeatable test input
		program = make([][]step, 2)
		var names []string
		for i := range program {
			for range r.IntN(5) {
				s := steps[r.IntN(len(steps))]
				program[i] = append(program[i], s)
				names = append(names, s.name)
			}
			names = append(names, "|")
		}
		method := []string{"GET", "POST", "HEAD"}[r.IntN(3)]
		path := "/x"
		if r.IntN(20) == 0 {
			path = "/unknown"
		}
		if a, w := get(plain, method, path), get(wrapped, method, path); a != w {
			t.Errorf("seed %d, %s %s: %s\nwithout: %s\nwith:    %s", seed, method, path, strings.Join(names, ", "), a, w)
			return
		}
	}
}
