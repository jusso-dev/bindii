package echoadapter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v4"

	"github.com/jusso-dev/bindii/internal/proxy"
	"github.com/jusso-dev/bindii/pkg/middleware"
)

func TestEchoAdapter(t *testing.T) {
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
	e := echo.New()
	e.Use(New(b))
	e.GET("/ok", func(c echo.Context) error { return c.String(http.StatusAccepted, "hi") })
	e.GET("/err", func(echo.Context) error { return echo.NewHTTPError(http.StatusTeapot, "nope") })
	e.GET("/bad", func(echo.Context) error { t.Error("handler ran for blocked request"); return nil })

	for path, want := range map[string]int{"/ok": http.StatusAccepted, "/err": http.StatusTeapot, "/bad": http.StatusForbidden} {
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want || observed != want {
			t.Errorf("%s: code %d observed %d want %d", path, rec.Code, observed, want)
		}
	}
}

func TestEchoSeesBlockedStatus(t *testing.T) {
	c := middleware.DefaultConfig()
	c.Mode = "enforce"
	b, err := middleware.New(middleware.Options{Config: &c, UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	b.Engine().SetStages([]proxy.Stage{proxy.StageFunc{N: "b", F: func(context.Context, *proxy.RequestContext) (proxy.Action, error) {
		return proxy.Action{Kind: proxy.ActionBlock}, nil
	}}})
	e := echo.New()
	var outer int
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			err := next(c)
			outer = c.Response().Status
			return err
		}
	})
	e.Use(New(b))
	e.GET("/", func(echo.Context) error { return nil })
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusForbidden || outer != http.StatusForbidden {
		t.Fatalf("client %d, echo saw %d", rec.Code, outer)
	}
}

func TestEchoSizeNotDoubled(t *testing.T) {
	b, err := middleware.New(middleware.Options{UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	e := echo.New()
	var size int64
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			err := next(c)
			size = c.Response().Size
			return err
		}
	})
	e.Use(New(b))
	e.GET("/", func(c echo.Context) error { return c.String(http.StatusOK, "hello") })
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Body.String() != "hello" || size != 5 {
		t.Fatalf("body %q size %d", rec.Body.String(), size)
	}
}
