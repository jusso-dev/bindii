package proxy

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/scoring"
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
		r.Host = hostName(hostOnly(r.Host))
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
	for _, host := range []string{"blog.example", "BLOG.example.:8080"} {
		if body := getHost(t, base, host, "/wp-login.php", "203.0.113.11"); !strings.HasPrefix(body, "real ") {
			t.Errorf("the visitor of %s gets %.60q", host, body)
		}
	}
	// The other sites keep the decoy, and who ran into it there is held.
	if !held("203.0.113.10") {
		t.Error("a client that hit the decoy of another site was let go")
	}
	if body := getHost(t, base, "shop.example", "/wp-login.php", "203.0.113.13"); strings.HasPrefix(body, "real ") || strings.Contains(body, "not found") {
		t.Errorf("shop.example has lost its decoy: %.60q", body)
	}
}

// Whoever has a page of their own on the server, or finds a name under which it
// refuses everything that starts with a dot, does not get rid of a decoy with it.
func TestVisitorsDoNotSwitchADecoyOff(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == "mine.example" && r.URL.Path == "/.env":
			_, _ = io.WriteString(w, "mine")
		case r.Host == "nobody.invalid" && strings.HasPrefix(r.URL.Path, "/."):
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	cfg.Upstream.PreserveHost = true
	cfg.Scoring.Enabled = false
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
	getHost(t, base, "shop.example", "/.env", "203.0.113.20") // and then at a page that is there
	getHost(t, base, "shop.example", "/.git/config", "203.0.113.21")
	time.Sleep(200 * time.Millisecond)
	getHost(t, base, "nobody.invalid", "/.env", "203.0.113.22")
	getHost(t, base, "mine.example", "/.env", "203.0.113.23")
	d.recheck(deception.Hit{Kind: deception.HitDecoy, Decoy: "/.env", Host: "mine.example", Time: time.Now(), Keys: []scoring.Key{{Kind: scoring.KeyIP, Val: "203.0.113.20"}}})
	d.recheck(deception.Hit{Kind: deception.HitDecoy, Decoy: "/.env", Host: "mine.example", Time: time.Now(), Keys: []scoring.Key{{Kind: scoring.KeyIP, Val: "203.0.113.21"}}})
	waitFor(t, func() bool { return !held("203.0.113.23") }) // it is a page
	for _, ip := range []string{"203.0.113.20", "203.0.113.21", "203.0.113.22"} {
		if !held(ip) {
			t.Errorf("%s was let go", ip)
		}
	}
	for i, host := range []string{"shop.example", "nobody.invalid"} {
		if body := getHost(t, base, host, "/.env", fmt.Sprintf("203.0.113.%d", 24+i)); !strings.Contains(body, "DATABASE_URL") {
			t.Errorf("%s has no decoy any more: %.60q", host, body)
		}
	}
}

// Scanners ask for an address instead of a name. The server may send them to the
// right one, whatever they ask for, but that is no page.
func TestScannersDoNotSwitchDecoysOff(t *testing.T) {
	cfg := deceptionConfig(t, shops(t), config.ModeEnforce)
	cfg.Upstream.PreserveHost = true
	decoys := decoysFromConfig(&cfg)
	served, clear, _, pending, _ := probeAll(t.Context(), &cfg, []string{"203.0.113.200", "nothing.invalid"}, decoys, newKnownEndpoints(), slog.New(slog.DiscardHandler))
	if len(served) != 0 || len(clear) != len(decoys) || pending != 0 {
		t.Errorf("served %v, %d of %d clear, %d pending", served, len(clear), len(decoys), pending)
	}
	// A name in the settings is taken at its word.
	cfg.TLS.ACME.Domains = []string{"203.0.113.200"}
	if served, _, _, _, _ = probeAll(t.Context(), &cfg, []string{"203.0.113.200"}, decoys, newKnownEndpoints(), slog.New(slog.DiscardHandler)); len(served) != len(decoys) {
		t.Errorf("a site that answers everything alike has %d decoys", len(decoys)-len(served))
	}
}

// Servers often send whoever asks for their address to the right name. If that is
// known, it is what counts.
func TestTheAddressOfASiteWithANameDoesNotCount(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "shop.example" {
			http.Redirect(w, r, "https://shop.example"+r.URL.Path, http.StatusMovedPermanently)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(up.Close)
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Upstream.PreserveHost = true
	decoys := decoysFromConfig(&cfg)
	for _, names := range [][]string{nil, {"shop.example"}} {
		cfg.TLS.ACME.Domains = names
		served, clear, _, pending, _ := probeAll(t.Context(), &cfg, nil, decoys, newKnownEndpoints(), slog.New(slog.DiscardHandler))
		if want := len(decoys) * len(names); len(clear) != want || len(served) != len(decoys)-want || pending != 0 {
			t.Errorf("with the names %v: %d served, %d of %d clear, %d pending", names, len(served), len(clear), len(decoys), pending)
		}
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

// Behind TLS an application often sends everybody who seems to come without it
// to the same address with https. The visitors do not get to see that, because
// X-Forwarded-Proto says how they came.
func TestConflictCheckOfASiteThatInsistsOnHTTPS(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("X-Forwarded-Proto") != "https":
			http.Redirect(w, r, "https://shop.example"+r.URL.RequestURI(), http.StatusMovedPermanently)
		case r.URL.Path == "/wp-login.php":
			_, _ = io.WriteString(w, "real wordpress")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	decoys := decoysFromConfig(&cfg)
	served, clear, _, pending, _ := probeAll(t.Context(), &cfg, nil, decoys, newKnownEndpoints(), slog.New(slog.DiscardHandler))
	if len(served) != 1 || len(clear) != len(decoys)-1 || pending != 0 {
		t.Errorf("served %v, %d of %d clear, %d pending", served, len(clear), len(decoys), pending)
	}
}

// The operator sees "too many redirects" in the browser, and nothing in
// Bindii's log. A hint there names the setting.
func TestRedirectInCirclesIsExplained(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch to := "http://shop.example" + r.URL.RequestURI(); {
		case r.URL.Path == "/cookie": // is it accepted?
			http.SetCookie(w, &http.Cookie{Name: "c", Value: "1"})
			http.Redirect(w, r, to, http.StatusFound)
		case r.URL.Path == "/old":
			http.Redirect(w, r, "http://shop.example/new", http.StatusFound)
		case r.URL.Path == "/https":
			http.Redirect(w, r, "https://shop.example/https", http.StatusFound)
		case r.Host != "shop.example":
			http.Redirect(w, r, to, http.StatusMovedPermanently)
		}
	}))
	t.Cleanup(up.Close)
	for _, c := range []struct {
		preserve bool
		paths    []string
		hints    int
	}{
		{false, []string{"/", "/?s=tea", "/a%2Fb/"}, 1}, // once is enough
		{false, []string{"/a%2Fb/?s=t%20ea&x"}, 1},
		{false, []string{"/cookie", "/old", "/https"}, 0},
		{true, []string{"/", "/cookie", "/old"}, 0},
	} {
		var log bytes.Buffer
		rt := mustRouter(t, RouterOptions{DefaultUpstream: up.URL, PreserveHost: c.preserve, Log: slog.New(slog.NewTextHandler(&log, nil))})
		for _, p := range c.paths {
			rt.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://shop.example"+p, nil))
		}
		if n := strings.Count(log.String(), "upstream.preserve_host"); n != c.hints {
			t.Errorf("%v with preserve_host %t: %d hints, want %d: %s", c.paths, c.preserve, n, c.hints, &log)
		}
	}
	// The application may be under a path that visitors do not see.
	below := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://shop.example"+strings.TrimPrefix(r.URL.RequestURI(), "/app"), http.StatusMovedPermanently)
	}))
	t.Cleanup(below.Close)
	var log bytes.Buffer
	rt := mustRouter(t, RouterOptions{DefaultUpstream: below.URL + "/app", Log: slog.New(slog.NewTextHandler(&log, nil))})
	rt.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://shop.example/tea%20cups?q=1", nil))
	if !strings.Contains(log.String(), "upstream.preserve_host") {
		t.Error("no hint for an application under a path")
	}
}

func TestSites(t *testing.T) {
	const a, b = "http://10.0.0.1", "http://10.0.0.2"
	keep := func(host string) config.Route {
		return config.Route{Host: host, PathPrefix: "/", Upstream: a, PreserveHost: true}
	}
	for name, c := range map[string]struct {
		routes       []config.Route
		preserve     bool
		known, asked []string
		want         []site
	}{
		"the upstream alone":            {nil, false, []string{"shop.example"}, []string{"x.example"}, []site{{a, "", false}}},
		"a name that is known":          {nil, true, []string{"Shop.example"}, nil, []site{{a, "", true}, {a, "shop.example", false}}},
		"names that visitors ask for":   {nil, true, nil, []string{"x.example:8080", "192.0.2.1"}, []site{{a, "", false}, {a, "x.example:8080", true}, {a, "192.0.2.1", true}}},
		"known and asked for":           {nil, true, []string{"shop.example"}, []string{"SHOP.example"}, []site{{a, "", true}, {a, "shop.example", false}}},
		"a pattern is no name":          {nil, true, []string{"*.shop.example"}, nil, []site{{a, "", false}}},
		"a route with a name":           {[]config.Route{keep("Shop.example.")}, false, []string{"blog.example"}, []string{"x.example"}, []site{{a, "shop.example", false}}},
		"a route for all names of some": {[]config.Route{keep("*.example")}, false, []string{"shop.example", "shop.test"}, []string{"b.example.:81", "badexample", "example"}, []site{{a, "", true}, {a, "shop.example", false}, {a, "b.example.:81", true}}},
		"a name with a route of its own": {[]config.Route{keep("*"), {Host: "api.example", PathPrefix: "/", Upstream: b, PreserveHost: true}, {Host: "shop.example", PathPrefix: "/api", Upstream: b, PreserveHost: true}}, false,
			[]string{"api.example", "shop.example"}, []string{"API.example:81", "x.example"},
			[]site{{a, "", true}, {a, "shop.example", false}, {b, "api.example", false}, {b, "shop.example", false}, {a, "x.example", true}}},
		"a name of a narrower pattern": {[]config.Route{keep("*.example"), {Host: "*.shop.example", PathPrefix: "/", Upstream: b, PreserveHost: true}}, false,
			[]string{"a.shop.example"}, nil, []site{{a, "", false}, {b, "", true}, {b, "a.shop.example", false}}},
		"two upstreams, one twice": {[]config.Route{{Host: "*", PathPrefix: "/", Upstream: a}, {Host: "*", PathPrefix: "/api", Upstream: b}, {Host: "x.example", PathPrefix: "/", Upstream: a}}, false, nil, nil,
			[]site{{a, "", false}, {b, "", false}}},
	} {
		cfg := config.Defaults()
		cfg.Upstream.URL, cfg.Upstream.PreserveHost, cfg.Proxy.Routes = a, c.preserve, c.routes
		if len(c.known) > 0 {
			cfg.TLS.ACME.Domains, cfg.Allowlist.WebBotAuth.Authorities = c.known[:1], c.known[1:]
		}
		own, visited, routes := sites(&cfg, c.asked)
		got := slices.Concat(own, visited)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
		n := 0
		for _, s := range got {
			n += len(routes[s])
			for _, r := range routes[s] {
				if r.Upstream != s.upstream {
					t.Errorf("%s: %v has a route to %s", name, s, r.Upstream)
				}
			}
		}
		if n < len(c.routes) {
			t.Errorf("%s: %d routes of %d", name, n, len(c.routes))
		}
	}
}

// What an application answers with tells whether it was a picture that somebody
// asked for, or data under the name of one.
func TestDataUnderTheNameOfAPictureCounts(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/users/") {
			w.Header().Set("Content-Type", "application/json")
		} else {
			w.Header().Set("Content-Type", "image/png")
		}
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(up.Close)
	srv, _ := startServer(t, scoringConfig(t, up.URL, config.ModeShadow))
	base := "http://" + srv.Addrs()[0].String()
	sent := 0
	paths := func(dir string) int {
		for i := range 30 {
			sent++
			getHost(t, base, "shop.example", fmt.Sprintf("/%s/%c%c.png", dir, 'a'+i%26, 'a'+i/26), "")
		}
		n := 0
		waitFor(t, func() bool {
			s, ok := srv.Scoring().Engine.Store().GetAt(scoring.Key{Kind: scoring.KeyIP, Val: "127.0.0.1"}, time.Now())
			n = s.DistinctPaths
			return ok && s.ShortRequests >= sent
		})
		return n
	}
	if n := paths("pictures"); n != 0 {
		t.Errorf("30 pictures count as %d paths", n)
	}
	if n := paths("users"); n != 30 {
		t.Errorf("30 users under the names of pictures count as %d paths", n)
	}
}
