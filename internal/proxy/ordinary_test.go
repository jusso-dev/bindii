package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// These tests do with the default detections, enforced, what people and
// their browsers do every day. None of it may look like an attack.

const firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

// visitors sends requests to a server as browsers do.
type visitors struct {
	t   *testing.T
	srv *Server
	c   *http.Client
}

func newVisitors(t *testing.T, app http.HandlerFunc) *visitors {
	t.Helper()
	up := httptest.NewServer(app)
	t.Cleanup(up.Close)
	cfg := scoringConfig(t, up.URL, config.ModeEnforce)
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	srv, _ := startServer(t, cfg)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxConnsPerHost: 6}}
	t.Cleanup(c.CloseIdleConnections)
	return &visitors{t: t, srv: srv, c: c}
}

// get requests a path from the address ip, and gives up after patience.
func (v *visitors) get(ip, userAgent, path string, patience time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+v.srv.Addrs()[0].String()+path, nil)
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-AU,en;q=0.5")
	resp, err := v.c.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// check fails the test if a scenario matched, or if the visitor does not get
// the page.
func (v *visitors) check(ip, userAgent, path, want string) {
	v.t.Helper()
	time.Sleep(300 * time.Millisecond) // detections are made in the background
	for name, n := range v.srv.scen.Engine.Stats().MatchesByScenario {
		if n > 0 {
			v.t.Errorf("scenario %s matched %d times", name, n)
		}
	}
	if body, err := v.get(ip, userAgent, path, 5*time.Second); err != nil || body != want {
		v.t.Errorf("%s: got %q, %v", path, body, err)
	}
}

// A search box that looks things up as its user types abandons each request
// as the next letter arrives. The user did nothing wrong and the
// application did not fail, so none of it may look like an error.
func TestSearchAsYouTypeIsNotProbing(t *testing.T) {
	const query = "opening hours of the city library on sunday"
	v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != query {
			<-r.Context().Done() // still searching when the next letter comes
			return
		}
		_, _ = io.WriteString(w, "found")
	})
	search := func(q string) string { return "/api/search?q=" + url.QueryEscape(q) }
	for i := 1; i < len(query); i++ {
		if _, err := v.get("203.0.113.1", firefox, search(query[:i]), 40*time.Millisecond); err == nil {
			t.Fatal("the request was answered before it was abandoned")
		}
	}
	v.check("203.0.113.1", firefox, search(query), "found")
}

// A dashboard loads its parts all at once. When the session has expired, all
// of them fail, and the user has to be able to sign in again.
func TestExpiredSessionIsNotProbing(t *testing.T) {
	v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "sign in")
	})
	var wg sync.WaitGroup
	for _, p := range []string{"me", "notifications", "messages/unread", "projects?limit=20", "teams", "billing/plan", "features",
		"usage?days=30", "activity?limit=50", "invitations", "settings", "tags"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = v.get("203.0.113.2", firefox, "/api/"+p, 5*time.Second)
		}()
	}
	wg.Wait()
	v.check("203.0.113.2", firefox, "/login", "sign in")
}
