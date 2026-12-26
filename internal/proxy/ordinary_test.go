package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

const iPhone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1"

// People with the same phone have the same fingerprint, and all of them ask
// for an icon that the site does not have. A site needs more than 50 of them
// within ten minutes before the fingerprint counts as common.
func TestVisitorsWithTheSamePhoneAreNotOneAttacker(t *testing.T) {
	v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/page-") {
			_, _ = io.WriteString(w, "page")
			return
		}
		http.NotFound(w, r)
	})
	ip := func(i int) string { return fmt.Sprintf("203.0.%d.7", i) }
	for i := range 45 {
		for _, p := range []string{fmt.Sprintf("/page-%d", i), "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/favicon.ico"} {
			if _, err := v.get(ip(i), iPhone, p, 5*time.Second); err != nil {
				t.Fatalf("visitor %d: %v", i, err)
			}
		}
	}
	v.check(ip(50), iPhone, "/page-1", "page")
}

// An attacker that changes its address is caught, whether it looks for
// pages or tries payloads, by what its fingerprint does from all of them.
func TestRotatingAddressesAreOneAttacker(t *testing.T) {
	words := strings.Fields("admin backup old test dev staging debug console graphql swagger openapi users orders uploads private config settings internal export import")
	for name, path := range map[string]func(i int) string{
		"pages":    func(i int) string { return "/" + words[i] },
		"payloads": func(i int) string { return "/search?q=" + url.QueryEscape(words[i]+"' OR "+words[(i+7)%len(words)]) },
	} {
		t.Run(name, func(t *testing.T) {
			v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/search" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				http.NotFound(w, r)
			})
			for i := range words {
				_, _ = v.get(fmt.Sprintf("203.0.%d.9", i%10), "python-httpx/0.27.0", path(i), 300*time.Millisecond)
				time.Sleep(20 * time.Millisecond) // detections are made in the background
			}
			if v.srv.scen.Engine.Stats().Matches == 0 {
				t.Error("no scenario matched")
			}
			if body, err := v.get("203.0.99.9", "python-httpx/0.27.0", "/", 300*time.Millisecond); err == nil {
				t.Errorf("a new address of the attacker is served %q", body)
			}
		})
	}
}
