package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/jusso-dev/bindii/internal/config"
)

// Copy buffers are shared between responses, so concurrent responses of
// different sizes must never see each other's bytes.
func TestPooledCopyBuffersDoNotMixResponses(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		_, _ = w.Write(bytes.Repeat([]byte(r.URL.Query().Get("c")), n))
	}))
	defer up.Close()
	front := httptest.NewServer(newTestEngine(Settings{}).Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL})))
	defer front.Close()

	sizes := []int{1, 100, copyBufferSize - 1, copyBufferSize, copyBufferSize + 1, 5 * copyBufferSize}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := string(rune('a' + g))
			for i := 0; i < 30; i++ {
				n := sizes[(g+i)%len(sizes)]
				resp, err := http.Get(fmt.Sprintf("%s/?c=%s&n=%d", front.URL, c, n))
				if err != nil {
					t.Error(err)
					return
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || !bytes.Equal(body, bytes.Repeat([]byte(c), n)) {
					t.Errorf("client %s: wrong body for %d bytes (got %d, err %v)", c, n, len(body), err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// Without a pool ReverseProxy allocates its copy buffer per response.
func TestEveryRouteUsesPooledCopyBuffers(t *testing.T) {
	rt := mustRouter(t, RouterOptions{Routes: []config.Route{
		{Host: "*", PathPrefix: "/a", Upstream: "http://127.0.0.1:1"},
		{Host: "*", PathPrefix: "/", Upstream: "http://127.0.0.1:2"},
	}})
	if len(rt.routes) != 2 {
		t.Fatalf("%d routes", len(rt.routes))
	}
	for _, r := range rt.routes {
		if r.proxy.BufferPool != copyBuffers {
			t.Errorf("route %s has no pooled copy buffer", r.label)
		}
	}
}

func TestBufferPoolRejectsForeignBuffers(t *testing.T) {
	p := newBufferPool()
	p.Put(make([]byte, 10))
	p.Put(nil)
	if b := p.Get(); len(b) != copyBufferSize {
		t.Fatalf("got a %d byte buffer", len(b))
	}
}
