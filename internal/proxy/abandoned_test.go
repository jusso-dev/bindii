package proxy

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// Only a request that nobody answered is recorded without a status. A
// client cannot hide an error by leaving once it has seen it, and an
// upstream that fails is still at fault.
func TestStatusOfAbandonedRequests(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			<-r.Context().Done()
		case "/error-then-slow":
			w.WriteHeader(http.StatusBadRequest)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		case "/broken":
			panic(http.ErrAbortHandler)
		}
	}))
	defer up.Close()
	cfg := scoringConfig(t, up.URL, config.ModeShadow)
	cfg.TLS = identityConfig(t, up.URL).TLS
	srv, _ := startServer(t, cfg)
	statuses := make(chan int, 10)
	srv.Engine().AddObserver(ObserverFunc(func(rc *RequestContext) { statuses <- rc.Response.Status }))
	for i, scheme := range []string{"http", "https"} {
		proto := []string{"HTTP/1.1", "HTTP/2.0"}[i]
		tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // #nosec G402 -- test certificate
		defer tr.CloseIdleConnections()
		for path, want := range map[string]int{"/slow": 0, "/error-then-slow": 400, "/broken": 502, "/": 200} {
			failed := srv.UpstreamErrors()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if path == "/slow" {
				time.AfterFunc(100*time.Millisecond, cancel)
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+srv.Addrs()[i].String()+path, nil)
			resp, err := tr.RoundTrip(req)
			cancel() // leaves, with or without a response
			if err == nil {
				_ = resp.Body.Close()
				if resp.Proto != proto || resp.StatusCode != want {
					t.Errorf("%s %s: answered %s %d, want %s %d", proto, path, resp.Proto, resp.StatusCode, proto, want)
				}
			} else if path != "/slow" {
				t.Fatalf("%s %s: %v", proto, path, err)
			}
			select {
			case got := <-statuses:
				if got != want {
					t.Errorf("%s %s: recorded %d, want %d", proto, path, got, want)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s %s was not recorded", proto, path)
			}
			if n := srv.UpstreamErrors() - failed; (n != 0) != (path == "/broken") {
				t.Errorf("%s %s: %d upstream errors", proto, path, n)
			}
		}
	}
}
