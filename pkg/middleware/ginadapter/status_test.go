package ginadapter

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/jusso-dev/bindii/internal/proxy"
	"github.com/jusso-dev/bindii/pkg/middleware"
)

func countingRouter(t *testing.T, outer ...gin.HandlerFunc) (*gin.Engine, *int, *int) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	b, err := middleware.New(middleware.Options{UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	status, n := new(int), new(int)
	b.Engine().AddObserver(proxy.ObserverFunc(func(rc *proxy.RequestContext) { *status = rc.Response.Status; *n++ }))
	r := gin.New()
	r.Use(outer...)
	r.Use(New(b))
	return r, status, n
}

// Gin lets a handler change the status until something is written. Bindii
// records the first one.
func TestGinStatusOverride(t *testing.T) {
	r, status, _ := countingRouter(t)
	r.GET("/", func(c *gin.Context) {
		c.Status(http.StatusOK)
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "no"})
	})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != *status {
		t.Fatalf("client got %d, Bindii recorded %d", rec.Code, *status)
	}
}

// With gin.Default's order (Recovery first), a request that makes the
// handler panic is answered with 500 and never recorded.
func TestGinPanicIsRecorded(t *testing.T) {
	r, _, n := countingRouter(t, gin.RecoveryWithWriter(io.Discard))
	r.GET("/", func(*gin.Context) { panic("bad input") })
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if *n != 1 {
		t.Fatalf("client got %d, observers ran %d times", rec.Code, *n)
	}
}
