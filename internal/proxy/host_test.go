package proxy

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
)

// getHost is getAs for a site with a name.
func getHost(t *testing.T, base, host, path, ip string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+path, nil)
	req.Host = host
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", "agent-"+ip+"/1.0")
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// shops is a server with a site for each name, one of them with WordPress, and
// nothing under its own address.
func shops(t *testing.T) string {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "203.0.113.200" { // sent to the right name
			http.Redirect(w, r, "https://shop.example"+r.URL.Path, http.StatusMovedPermanently)
			return
		}
		if strings.HasSuffix(r.Host, ".example") && r.URL.Path == "/" || r.Host == "blog.example" && r.URL.Path == "/wp-login.php" {
			_, _ = io.WriteString(w, "real "+r.Host+r.URL.Path)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(up.Close)
	return up.URL
}

func probed(t *testing.T, srv *Server) {
	t.Helper()
	d := srv.Deception()
	waitFor(t, func() bool {
		d.probeMu.Lock()
		defer d.probeMu.Unlock()
		return len(d.clear)+len(d.probed) == len(d.decoyCfg)
	})
}

// Many applications build links and redirects from the Host header, or compare
// it with the origin of a form. WordPress sends visitors round in circles if it
// gets another one than they asked for.
func TestUpstreamPreserveHost(t *testing.T) {
	up := shops(t)
	for _, routes := range [][]config.Route{nil, {{Host: "blog.example", PathPrefix: "/", Upstream: up}}} {
		cfg := deceptionConfig(t, up, config.ModeEnforce)
		cfg.Upstream.PreserveHost, cfg.Proxy.Routes = true, routes
		srv, _ := startServer(t, cfg)
		if body := getHost(t, "http://"+srv.Addrs()[0].String(), "blog.example", "/", "203.0.113.7"); body != "real blog.example/" {
			t.Errorf("with %d routes the application answers %q", len(routes), body)
		}
	}
}

// The conflict check has to ask for the site that visitors get.
func TestConflictCheckAsksForTheSiteByName(t *testing.T) {
	up := shops(t)
	for name, set := range map[string]func(*config.Config){
		"a route for the name": func(c *config.Config) {
			c.Proxy.Routes = []config.Route{{Host: "blog.example", PathPrefix: "/", Upstream: up, PreserveHost: true}}
		},
		"a name in the settings": func(c *config.Config) {
			c.Upstream.PreserveHost = true
			c.Allowlist.WebBotAuth.Authorities = []string{"*.shop.example", "blog.example"}
		},
	} {
		cfg := deceptionConfig(t, up, config.ModeEnforce)
		cfg.Deception.ExcludeIfUpstreamServes = true
		set(&cfg)
		srv, _ := startServer(t, cfg)
		probed(t, srv)
		base := "http://" + srv.Addrs()[0].String()
		if body := getHost(t, base, "blog.example", "/wp-login.php", "203.0.113.8"); body != "real blog.example/wp-login.php" {
			t.Errorf("%s: a decoy is in the place of a page: %.60q", name, body)
		}
		if body := getHost(t, base, "blog.example", "/.env", "203.0.113.9"); !strings.Contains(body, "DATABASE_URL") {
			t.Errorf("%s: no decoy where there is no page: %.60q", name, body)
		}
	}
}

// If nothing tells the name of a site, its visitors do.
func TestDecoyGivesWayOnTheSiteThatWasAskedFor(t *testing.T) {
	cfg := deceptionConfig(t, shops(t), config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	cfg.Upstream.PreserveHost = true
	cfg.Scoring.Enabled = false // the score of a hit fades within a minute
	srv, _ := startServer(t, cfg)
	d := srv.Deception()
	probed(t, srv)
	d.probeMu.Lock()
	d.recheckEvery = 50 * time.Millisecond
	d.probeMu.Unlock()
	base := "http://" + srv.Addrs()[0].String()
	held := func(ip string) bool {
		_, ok := d.Decisions().Lookup(clientFor(ip), "", time.Now(), decision.Skip{})
		return ok
	}
	getHost(t, base, "shop.example", "/wp-login.php", "203.0.113.10")
	time.Sleep(200 * time.Millisecond)
	if !held("203.0.113.10") {
		t.Fatal("a client that hit a decoy is not held")
	}
	getHost(t, base, "blog.example", "/wp-login.php", "203.0.113.11")
	waitFor(t, func() bool { return !held("203.0.113.11") })
	if body := getHost(t, base, "blog.example", "/wp-login.php", "203.0.113.11"); body != "real blog.example/wp-login.php" {
		t.Errorf("the visitor gets %.60q", body)
	}
}

// Scanners ask for an address instead of a name. The server may send them to the
// right one, whatever they ask for, but that is no page.
func TestScannersDoNotSwitchDecoysOff(t *testing.T) {
	cfg := deceptionConfig(t, shops(t), config.ModeEnforce)
	cfg.Upstream.PreserveHost = true
	decoys := decoysFromConfig(&cfg)
	served, clear, pending := probeAll(t.Context(), &cfg, []string{"203.0.113.200", "nothing.invalid"}, decoys, newKnownEndpoints(), slog.New(slog.DiscardHandler))
	if len(served) != 0 || len(clear) != len(decoys) || pending != 0 {
		t.Errorf("served %v, %d of %d clear, %d pending", served, len(clear), len(decoys), pending)
	}
	// A name in the settings is taken at its word.
	cfg.TLS.ACME.Domains = []string{"203.0.113.200"}
	if served, _, _ = probeAll(t.Context(), &cfg, []string{"203.0.113.200"}, decoys, newKnownEndpoints(), slog.New(slog.DiscardHandler)); len(served) != len(decoys) {
		t.Errorf("a site that answers everything alike has %d decoys", len(decoys)-len(served))
	}
}

// With routes, nothing goes to upstream.url, and nobody has to set it.
func TestConflictCheckAsksOnlyWhereRequestsGo(t *testing.T) {
	cfg := deceptionConfig(t, "http://127.0.0.1:1", config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	cfg.Proxy.Routes = []config.Route{{Host: "*", PathPrefix: "/", Upstream: shops(t)}}
	srv, _ := startServer(t, cfg)
	probed(t, srv)
	if body := getHost(t, "http://"+srv.Addrs()[0].String(), "shop.example", "/.env", "203.0.113.12"); !strings.Contains(body, "DATABASE_URL") {
		t.Errorf("no decoy: %.60q", body)
	}
}
