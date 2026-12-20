package ginadapter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/jusso-dev/bindii/internal/proxy"
	"github.com/jusso-dev/bindii/pkg/middleware"
)

func TestGinAdapter(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c := middleware.DefaultConfig()
	c.Mode = "enforce"
	b, err := middleware.New(middleware.Options{Config: &c, UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	var observed int
	b.Engine().AddObserver(proxy.ObserverFunc(func(rc *proxy.RequestContext) { observed = rc.Response.Status }))
	b.Engine().SetStages([]proxy.Stage{proxy.StageFunc{N: "b", F: func(_ context.Context, rc *proxy.RequestContext) (proxy.Action, error) {
		if rc.Request.URL.Path == "/bad" {
			return proxy.Action{Kind: proxy.ActionBlock}, nil
		}
		return proxy.Action{}, nil
	}}})
	r := gin.New()
	r.Use(New(b))
	r.GET("/ok", func(c *gin.Context) { c.String(http.StatusCreated, "hi") })
	r.GET("/bad", func(c *gin.Context) { t.Error("handler ran for blocked request") })

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ok", nil))
	if rec.Code != http.StatusCreated || rec.Body.String() != "hi" || observed != http.StatusCreated {
		t.Fatalf("ok: %d %q observed %d", rec.Code, rec.Body.String(), observed)
	}
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bad", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad: %d", rec.Code)
	}
}

func TestGinWriterRestored(t *testing.T) {
	gin.SetMode(gin.TestMode)
	b, err := middleware.New(middleware.Options{UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	var after gin.ResponseWriter
	var before gin.ResponseWriter
	r.Use(func(c *gin.Context) {
		before = c.Writer
		c.Next()
		after = c.Writer
	})
	r.Use(New(b))
	r.GET("/", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if after != before {
		t.Fatal("outer middleware sees Bindii's writer after the request")
	}
	if after.Status() != http.StatusNoContent {
		t.Fatalf("gin status %d", after.Status())
	}
}

func TestGinStatusVariants(t *testing.T) {
	gin.SetMode(gin.TestMode)
	b, err := middleware.New(middleware.Options{UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	var observed int
	b.Engine().AddObserver(proxy.ObserverFunc(func(rc *proxy.RequestContext) { observed = rc.Response.Status }))
	r := gin.New()
	r.Use(New(b))
	r.GET("/json", func(c *gin.Context) { c.JSON(http.StatusAccepted, gin.H{"a": 1}) })
	r.GET("/status-then-string", func(c *gin.Context) { c.Status(http.StatusTeapot); c.String(http.StatusTeapot, "x") })
	r.GET("/abort", func(c *gin.Context) { c.AbortWithStatus(http.StatusUnauthorized) })
	r.GET("/now", func(c *gin.Context) { c.Writer.WriteHeader(http.StatusCreated); c.Writer.WriteHeaderNow() })
	for path, want := range map[string]int{"/json": 202, "/status-then-string": 418, "/abort": 401, "/now": 201} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want || observed != want {
			t.Errorf("%s: client %d observed %d want %d", path, rec.Code, observed, want)
		}
	}
}
