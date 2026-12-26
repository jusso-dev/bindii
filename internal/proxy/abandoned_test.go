package proxy

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// A search box that looks things up as its user types abandons each request
// as the next letter arrives. The user did nothing wrong and the
// application did not fail, so none of it may look like an error.
func TestSearchAsYouTypeIsNotProbing(t *testing.T) {
	const query = "opening hours of the city library on sunday"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != query {
			<-r.Context().Done() // still searching when the next letter comes
			return
		}
		_, _ = io.WriteString(w, "found")
	}))
	defer up.Close()
	cfg := scoringConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	defer c.CloseIdleConnections()
	search := func(q string, patience time.Duration) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
			"http://"+srv.Addrs()[0].String()+"/api/search?q="+url.QueryEscape(q), nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Accept-Language", "en-AU,en;q=0.5")
		resp, err := c.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	for i := 1; i < len(query); i++ {
		if _, err := search(query[:i], 40*time.Millisecond); err == nil {
			t.Fatal("the request was answered before it was abandoned")
		}
	}
	time.Sleep(300 * time.Millisecond) // detections are made in the background
	body, err := search(query, 5*time.Second)
	if err != nil || !strings.Contains(body, "found") {
		t.Errorf("the finished search got %q, %v", body, err)
	}
	for name, n := range srv.scen.Engine.Stats().MatchesByScenario {
		if n > 0 {
			t.Errorf("scenario %s matched %d times", name, n)
		}
	}
}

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
