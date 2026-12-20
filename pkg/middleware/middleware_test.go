package middleware

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/proxy"
)

func quiet() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestWrapsHandlerAndKeepsInterfaces(t *testing.T) {
	b, err := New(Options{Logger: quiet(), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close(context.Background()) }()
	h := b.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Error("Flusher lost")
		}
		if _, ok := w.(http.Hijacker); !ok {
			t.Error("Hijacker lost")
		}
		if r.URL.Path == "/hijack" {
			conn, brw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = brw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nhijacked")
			_ = brw.Flush()
			_ = conn.Close()
			return
		}
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "second")
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "firstsecond" {
		t.Fatalf("body %q", body)
	}

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, "GET /hijack HTTP/1.1\r\nHost: x\r\n\r\n")
	r, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := io.ReadAll(r.Body)
	if string(hb) != "hijacked" {
		t.Fatalf("hijack body %q", hb)
	}
}

func TestPipelineRunsInEmbeddedMode(t *testing.T) {
	c := DefaultConfig()
	c.Mode = "enforce"
	b, err := New(Options{Config: &c, Logger: quiet(), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	b.Engine().SetStages([]proxy.Stage{proxy.StageFunc{N: "block", F: func(_ context.Context, rc *proxy.RequestContext) (proxy.Action, error) {
		if rc.Request.URL.Path == "/bad" {
			return proxy.Action{Kind: proxy.ActionBlock}, nil
		}
		return proxy.Action{}, nil
	}}})
	h := b.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app") }))
	for path, want := range map[string]int{"/ok": 200, "/bad": 403} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
}

func TestForwardedHeadersStrippedWhenNotLocal(t *testing.T) {
	b, err := New(Options{Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	var seen string
	h := b.Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r.Header.Get("X-Forwarded-For") }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if seen != "" {
		t.Fatalf("spoofed header passed: %q", seen)
	}
}

func TestOptionsValidation(t *testing.T) {
	c := DefaultConfig()
	if _, err := New(Options{ConfigPath: "x", Config: &c}); err == nil {
		t.Fatal("both sources accepted")
	}
	c.Inspection.FailMode = "sideways"
	if _, err := New(Options{Config: &c}); err == nil {
		t.Fatal("invalid config accepted")
	}
}

func TestConfigFileReload(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bindii.yaml")
	if err := os.WriteFile(p, []byte("mode: shadow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := New(Options{ConfigPath: p, Logger: quiet(), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close(context.Background()) }()
	if !b.Engine().Settings().Shadow {
		t.Fatal("expected shadow")
	}
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(p, []byte("mode: enforce\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for b.Engine().Settings().Shadow {
		if time.Now().After(deadline) {
			t.Fatal("reload not applied")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func BenchmarkMiddlewareAllow(b *testing.B) {
	bi, err := New(Options{Logger: quiet(), UpstreamIsLocal: true})
	if err != nil {
		b.Fatal(err)
	}
	h := bi.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h.ServeHTTP(rec, req)
	}
}
