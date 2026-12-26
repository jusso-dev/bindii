package middleware

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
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

func TestIdentityInEmbeddedMode(t *testing.T) {
	c := DefaultConfig()
	c.Server.TrustedProxies = []string{"192.0.2.0/24"}
	c.Identity.GeoIP.ASNDB, c.Identity.GeoIP.CountryDB = "", ""
	b, err := New(Options{Config: &c, Logger: quiet(), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close(context.Background()) }()
	var got string
	var key string
	b.Engine().AddObserver(proxy.ObserverFunc(func(rc *proxy.RequestContext) { got = rc.Client.IP.String(); key = rc.Client.CorrelationKey }))
	h := b.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "/", nil) // RemoteAddr 192.0.2.1
	req.Header.Set("X-Forwarded-For", "198.51.100.5")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "198.51.100.5" || len(key) != 16 {
		t.Fatalf("ip %q key %q", got, key)
	}
}

func TestEmbeddedModeWritesNoSecret(t *testing.T) {
	dir := t.TempDir()
	c := DefaultConfig()
	c.State.DataDir = dir
	b, err := New(Options{Config: &c, Logger: quiet(), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close(context.Background())
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("middleware wrote %d files to the data dir", len(entries))
	}
}

func TestSharedSecretKeysAgree(t *testing.T) {
	keyFor := func() string {
		c := DefaultConfig()
		b, err := New(Options{Config: &c, Logger: quiet(), UpstreamIsLocal: true, CorrelationSecret: []byte("shared-deployment-secret")})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = b.Close(context.Background()) }()
		var key string
		b.Engine().AddObserver(proxy.ObserverFunc(func(rc *proxy.RequestContext) { key = rc.Client.CorrelationKey }))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("User-Agent", "curl/8.11.1")
		b.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), req)
		return key
	}
	if a, b := keyFor(), keyFor(); a == "" || a != b {
		t.Fatalf("replicas disagree: %q %q", a, b)
	}
}

func TestEmbeddedReloadKeepsAPIDecoysOut(t *testing.T) {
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
	has := func(path string) bool {
		for _, d := range b.decep.Svc.Decoys() {
			if d.Path == path || d.Path == path+"/" {
				return true
			}
		}
		return false
	}
	if has("/mcp") || has("/v1/chat/completions") {
		t.Fatal("API decoys present at start")
	}
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(p, []byte("mode: enforce\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for b.Engine().Settings().Shadow && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if has("/mcp") || has("/v1/chat/completions") {
		t.Fatal("reload brought the API decoys back")
	}
}

// An application that embeds Bindii has no CLI: RolloutStatus and
// RolloutResume are how it sees and ends an automatic rollback.
func TestEmbeddedRollbackCanBeResumed(t *testing.T) {
	c := DefaultConfig()
	c.Mode = "enforce"
	c.Rollback.MinRequests = 50
	b, err := New(Options{Config: &c, Logger: quiet(), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close(context.Background()) }()
	b.Engine().SetStages([]proxy.Stage{proxy.StageFunc{N: "block", F: func(_ context.Context, _ *proxy.RequestContext) (proxy.Action, error) {
		return proxy.Action{Kind: proxy.ActionBlock}, nil
	}}})
	h := b.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	visitor := 0
	get := func() int { // each from another address: a client counts only so often
		visitor++
		rec, req := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		req.RemoteAddr = fmt.Sprintf("198.51.100.%d:4711", visitor)
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if mode, forced, _ := b.RolloutStatus(); mode != "enforce" || forced || b.RolloutResume() {
		t.Fatalf("before the rollback: %s, forced %v", mode, forced)
	}
	if code := get(); code != http.StatusForbidden {
		t.Fatalf("not enforcing: %d", code)
	}
	for range 100 {
		get()
	}
	for deadline := time.Now().Add(time.Minute); ; {
		if time.Now().After(deadline) {
			t.Fatal("no rollback")
		}
		if mode, forced, reason := b.RolloutStatus(); forced {
			if mode != "enforce" || reason == "" {
				t.Fatalf("mode %q, reason %q", mode, reason)
			}
			break
		}
		time.Sleep(10 * time.Millisecond) // the breaker evaluates in the background
	}
	if code := get(); code != http.StatusOK {
		t.Fatalf("still enforcing after the rollback: %d", code)
	}
	if !b.RolloutResume() || b.RolloutResume() {
		t.Fatal("RolloutResume must report whether a rollback was active")
	}
	if code := get(); code != http.StatusForbidden {
		t.Fatalf("not enforcing after the resume: %d", code)
	}
}

// Shutdown waits for every request, and the tarpit holds some for minutes.
func TestDrainLetsShutdownFinish(t *testing.T) {
	c := DefaultConfig()
	c.Mode = "enforce"
	c.Tarpit.MaxDuration = config.Duration(time.Hour)
	b, err := New(Options{Config: &c, Logger: quiet(), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close(context.Background()) }()
	b.Engine().SetStages([]proxy.Stage{proxy.StageFunc{N: "tarpit", F: func(_ context.Context, _ *proxy.RequestContext) (proxy.Action, error) {
		return proxy.Action{Kind: proxy.ActionTarpit}, nil
	}}})
	srv := httptest.NewUnstartedServer(b.Handler(http.NotFoundHandler()))
	srv.Config.RegisterOnShutdown(b.Drain)
	srv.Start()
	defer srv.Close()
	resp, err := http.Get(srv.URL) // returns with the headers; the body drips
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := srv.Config.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// Settings that switch protection off for everyone are pointed out, however
// the configuration is given.
func TestWarnsAboutTheConfiguration(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Allowlist.Paths = []string{"/"}
	file := filepath.Join(t.TempDir(), "bindii.yaml")
	if err := os.WriteFile(file, []byte("allowlist: {paths: [/]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]Options{"struct": {Config: &cfg}, "file": {ConfigPath: file}} {
		var out bytes.Buffer
		o.Logger = slog.New(slog.NewTextHandler(&out, nil))
		b, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Close(t.Context()); err != nil {
			t.Error(err)
		}
		if n := strings.Count(out.String(), "allowlist.paths"); n != 1 {
			t.Errorf("%s: %d warnings in %q", name, n, out.String())
		}
	}
}
