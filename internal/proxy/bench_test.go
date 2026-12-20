package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"
)

// BenchmarkEngineAllow measures the pipeline overhead on the allow fast
// path with an in-process handler.
func BenchmarkEngineAllow(b *testing.B) {
	e := NewEngine(Settings{Budget: time.Millisecond, ErrorThreshold: 20, Window: time.Minute, Cooldown: time.Minute, MaxBodyInspect: 64 << 10}, quietLog())
	h := e.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	req := httptest.NewRequest(http.MethodGet, "http://x/", nil)
	w := &discardWriter{h: http.Header{}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h.ServeHTTP(w, req)
	}
}

// BenchmarkProxyAllow proxies a simple GET to a local upstream through the
// full pipeline and router, and reports added p50/p99 latency against a
// direct request to the same upstream.
func BenchmarkProxyAllow(b *testing.B) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer up.Close()
	rt, err := NewRouter(RouterOptions{DefaultUpstream: up.URL, ResponseHeaderTimeout: 5 * time.Second, IdleConnTimeout: time.Minute, Log: quietLog()})
	if err != nil {
		b.Fatal(err)
	}
	e := NewEngine(Settings{Budget: time.Millisecond, ErrorThreshold: 20, Window: time.Minute, Cooldown: time.Minute, MaxBodyInspect: 64 << 10}, quietLog())
	front := httptest.NewServer(e.Handler(rt))
	defer front.Close()
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 16}}

	measure := func(url string, n int) []time.Duration {
		out := make([]time.Duration, 0, n)
		for i := 0; i < n; i++ {
			t0 := time.Now()
			resp, err := client.Get(url)
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			out = append(out, time.Since(t0))
		}
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
		return out
	}
	pct := func(d []time.Duration, p float64) time.Duration { return d[int(float64(len(d)-1)*p)] }

	measure(front.URL, 100) // warm up
	measure(up.URL, 100)
	b.ResetTimer()
	viaProxy := measure(front.URL, b.N)
	b.StopTimer()
	direct := measure(up.URL, max(b.N, 100))
	b.ReportMetric(float64(pct(viaProxy, 0.5)-pct(direct, 0.5))/1e3, "added-p50-us")
	b.ReportMetric(float64(pct(viaProxy, 0.99)-pct(direct, 0.99))/1e3, "added-p99-us")
}

type discardWriter struct{ h http.Header }

func (d *discardWriter) Header() http.Header         { return d.h }
func (d *discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardWriter) WriteHeader(int)             {}
