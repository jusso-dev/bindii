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
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/scoring"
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
	return v.send(ip, userAgent, http.MethodGet, path, "", patience)
}

// send is get for any method, with a JSON body unless it is empty.
func (v *visitors) send(ip, userAgent, method, path, body string, patience time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, method, "http://"+v.srv.Addrs()[0].String()+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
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

// graphQL are requests of one page of an application with one endpoint.
var graphQL = func() (out []string) {
	for _, q := range []string{"viewer { id name }", "notifications(first: 20) { title read }", "projects(archived: false) { slug owner }",
		"teams { name members }", "billing { plan renews }", "features { key enabled }", "usage(days: 30) { day total }",
		"activity(limit: 50) { actor verb }", "invitations { email }", "settings { theme locale }", "tags { label colour }",
		"messages(unread: true) { from subject }", "releases(first: 3) { version notes }", "search(recent: true) { term }"} {
		out = append(out, fmt.Sprintf(`{"query":"query { %s }"}`, q))
	}
	return out
}()

// Some answers say nothing about what was sent: that the session has
// expired, that there were too many requests, or that the application is
// down. A client that sends something else next has not learned from them.
func TestAnswersThatDoNotJudgeThePayload(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					w.WriteHeader(status)
					return
				}
				_, _ = io.WriteString(w, "welcome back")
			})
			rec := &scoreRecorder{}
			v.srv.Engine().AddObserver(rec)
			for range 8 {
				for _, q := range graphQL {
					if _, err := v.send("203.0.113.3", firefox, http.MethodPost, "/graphql", q, 5*time.Second); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(100 * time.Millisecond) // the page is loaded again
			}
			v.check("203.0.113.3", firefox, "/", "welcome back")
			if peak := rec.peak(); peak > 20 {
				t.Errorf("behaviour score %.1f", peak)
			}
		})
	}
}

// Bindii's own answers are no errors of the client either. The page of a
// client that is to be challenged goes on asking for its data, and gets a
// 403 each time. That must not turn into a tarpit, or a person never gets to
// see the challenge.
func TestChallengedPageIsNotProbing(t *testing.T) {
	v := newVisitors(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app") })
	rec := &scoreRecorder{}
	v.srv.Engine().AddObserver(rec)
	v.srv.Deception().Decisions().Put(DecisionRecord{Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.5"},
		Action: ActionChallenge, Reason: "test", Origin: "feed", Expires: time.Now().Add(time.Hour)})
	for i := range 40 { // endpoints of their own
		if b, err := v.get("203.0.113.5", firefox, fmt.Sprintf("/api/part-%c%c", 'a'+i/26, 'a'+i%26), 5*time.Second); err != nil || b == "app" {
			t.Fatalf("not challenged: %q, %v", b, err)
		}
	}
	for range 4 {
		for _, q := range graphQL {
			if b, err := v.send("203.0.113.5", firefox, http.MethodPost, "/graphql", q, 5*time.Second); err != nil || b == "app" {
				t.Fatalf("not challenged: %q, %v", b, err)
			}
		}
	}
	time.Sleep(300 * time.Millisecond)
	if st := v.srv.scen.Engine.Stats(); st.Matches > 0 {
		t.Errorf("scenarios matched: %v", st.MatchesByScenario)
	}
	if peak := rec.peak(); peak > 20 {
		t.Errorf("behaviour score %.1f", peak)
	}
}

// Links and forms are full of values that nobody wrote by hand: the click
// identifiers of advertisements, the codes of a sign-in at another site,
// addresses within addresses, and the boundaries and markup of what is
// posted. An editor who comes from an advertisement, signs in, uploads a
// picture and writes is not trying encodings.
func TestOrdinaryValuesAreNotEncodingTricks(t *testing.T) {
	v := newVisitors(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app") })
	get := func(path string) {
		t.Helper()
		if _, err := v.get("203.0.113.7", firefox, path, 5*time.Second); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	post := func(path, body string) {
		t.Helper()
		if _, err := v.send("203.0.113.7", firefox, http.MethodPost, path, body, 5*time.Second); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	get("/?gclid=Cj0KCQiAoOLKBhDaARIsAHgDpJw8RzTkXvQeFbNmYcZsLdWiJhGoPuBtSaMnVrCxKyEq1UwAaAnZ0EALw_wcB")
	get("/pricing?fbclid=IwAR0aBdEfGhXyZwQrStLmNoPkJiHgFeDcBa9876zYxWvUtSrQpOnMlKjIhGf&utm_campaign=Spring%20sale")
	get("/login?next=%2Feditor%3Fdraft%3D12%26ref%3D%252Fpricing")
	get("/oauth/callback?code=4%2F0AfJohXmQwErTyUiOpAsDfGhJkLzXcVbNm_aBcDeFgHiJ&state=xYzAbCdEfGhQ")
	post("/upload", "------WebKitFormBoundary7MA4YWxkTrZu0gWa\r\nContent-Disposition: form-data; name=\"file\"; filename=\"cat.png\"\r\n\r\nPNG\r\n------WebKitFormBoundary7MA4YWxkTrZu0gWa--\r\n")
	for _, text := range []string{
		`<!-- wp:paragraph --><p>Fish &amp; chips -- the classic</p><!-- /wp:paragraph -->`,
		`<p>a &lt; b</p>`, `caf\u00e9 \u0026 bar`, `it\u0027s \u003cb\u003enew\u003c/b\u003e`, `<style>.a{--main-colour:red}</style> 100%25 &gt; 50%25`,
		`<img src=\"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk\"> &quot;hi&quot;`,
	} {
		post("/api/drafts/12", `{"content":"`+text+`"}`)
	}
	v.check("203.0.113.7", firefox, "/editor?draft=12", "app")
}

// An application may have an API at the paths where MCP servers and language
// models are found. Its clients get errors like those of any other API.
func TestClientsOfAnAPIAreNotLookingForOne(t *testing.T) {
	status := map[string]int{"/messages": http.StatusUnauthorized, "/messages/17": http.StatusNotFound, "/v1/chat/completions": http.StatusBadRequest,
		"/v1/embeddings": http.StatusTooManyRequests, "/v1/models": http.StatusBadGateway, "/v1/completions": http.StatusForbidden, "/sse": http.StatusInternalServerError}
	v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
		if s := status[r.URL.Path]; s != 0 {
			w.WriteHeader(s)
			return
		}
		_, _ = io.WriteString(w, "app")
	})
	const app = "ExampleChat/7.1 (Android 16)"
	for p := range status {
		if _, err := v.get("203.0.113.6", app, p, 5*time.Second); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	v.check("203.0.113.6", app, "/inbox", "app")
}

// Many pages load their settings from /config.json. That fails while the
// application restarts, or while Bindii challenges the visitor, but only
// someone who looks for the settings of others asks a site for the file that
// does not have one.
func TestPageThatLoadsItsSettingsIsNotLookingForSecrets(t *testing.T) {
	var up atomic.Bool
	v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !up.Load():
			w.WriteHeader(http.StatusBadGateway)
		case r.URL.Path == "/backup.zip":
			http.NotFound(w, r)
		default:
			_, _ = io.WriteString(w, "app")
		}
	})
	v.srv.Deception().Decisions().Put(DecisionRecord{Key: scoring.Key{Kind: scoring.KeyIP, Val: "203.0.113.9"},
		Action: ActionChallenge, Reason: "test", Origin: "feed", Expires: time.Now().Add(time.Hour)})
	for _, ip := range []string{"203.0.113.8", "203.0.113.9"} {
		if _, err := v.get(ip, firefox, "/config.json", 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	up.Store(true)
	v.check("203.0.113.8", firefox, "/config.json", "app")
	if _, err := v.get("203.0.113.10", firefox, "/backup.zip", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := v.srv.scen.Engine.Stats().MatchesByScenario["bindii/secret-file-recon"]; n != 1 {
		t.Errorf("looking for a backup matched %d times, want 1", n)
	}
}

// During an outage every page fails for everyone, and people try others.
func TestVisitorsDuringAnOutageAreNotOneAttacker(t *testing.T) {
	var up atomic.Bool
	v := newVisitors(t, func(w http.ResponseWriter, _ *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, "back again")
	})
	for i := range 60 {
		if _, err := v.get(fmt.Sprintf("203.0.%d.8", i%20), iPhone, fmt.Sprintf("/page-%d", i), 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	up.Store(true)
	v.check("203.0.1.8", iPhone, "/", "back again")
}

// A page asks for several different things together, over HTTP/1.1 on up to six
// connections. If what answers them is down, that is no reason to hold its
// visitors up as well.
func TestPageWithABrokenBackend(t *testing.T) {
	v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" {
			_, _ = io.WriteString(w, "a page")
			return
		}
		time.Sleep(200 * time.Millisecond) // longer than it takes to send them
		w.WriteHeader(http.StatusInternalServerError)
	})
	words := strings.Fields("viewer cart orders reviews products banners stock prices wishlist messages badges stores offers search menu footer profile address coupons returns")
	for page := range 4 { // one straight after the other
		v.check("203.0.113.4", iPhone, fmt.Sprintf("/page-%c", 'a'+page), "a page")
		var wg sync.WaitGroup
		for i := range 6 {
			wg.Go(func() {
				w := func(k int) string { return words[(page*6+i*7+k*3)%20] }
				_, _ = v.send("203.0.113.4", iPhone, http.MethodPost, "/graphql", fmt.Sprintf(`{"query":"{ %s { id %s { %s } } }"}`, w(0), w(1), w(page)), 5*time.Second)
			})
		}
		wg.Wait()
	}
	time.Sleep(300 * time.Millisecond)
	v.check("203.0.113.4", iPhone, "/", "a page")
}

// Guessing passwords, on the other hand, is told apart by the same answer.
func TestPasswordGuessingIsProbing(t *testing.T) {
	v := newVisitors(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	for _, p := range strings.Fields("password letmein qwerty dragon monkey sunshine princess football shadow master welcome batman trustno iloveyou") {
		_, _ = v.send("203.0.113.4", "python-httpx/0.27.0", http.MethodPost, "/api/login", fmt.Sprintf(`{"user":"admin","password":%q}`, p), 300*time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if v.srv.scen.Engine.Stats().Matches == 0 {
		t.Error("no scenario matched")
	}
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
			if body, err := v.get("203.0.99.9", "python-httpx/0.27.0", "/", 300*time.Millisecond); err == nil && !strings.Contains(body, "Checking your browser") {
				t.Errorf("a new address of the attacker is served %q", body)
			}
		})
	}
}

// An attacker may well use the same browser as the visitors of a site, or
// say so. What it does must not be held against them.
func TestAttackerWithTheBrowserOfVisitors(t *testing.T) {
	for name, attack := range map[string]func(v *visitors){
		"decoy": func(v *visitors) { _, _ = v.get("203.0.200.1", firefox, "/.env", 300*time.Millisecond) },
		"probing": func(v *visitors) {
			for i := range 20 {
				_, _ = v.send("203.0.200.1", firefox, http.MethodPost, "/api/search", fmt.Sprintf(`{"q":"%s' OR %c"}`, strings.Fields("a union null admin sleep")[i%5], 'a'+i), 300*time.Millisecond)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/search":
					w.WriteHeader(http.StatusBadRequest)
				case "/":
					_, _ = io.WriteString(w, "home")
				default:
					http.NotFound(w, r)
				}
			})
			visit := func(when string) {
				t.Helper()
				for i := range 6 {
					if b, err := v.get(fmt.Sprintf("203.0.%d.3", i), firefox, "/", 5*time.Second); err != nil || b != "home" {
						t.Errorf("visitor %d %s: %.40q, %v", i, when, b, err)
						return
					}
				}
			}
			visit("before")
			attack(v)
			time.Sleep(300 * time.Millisecond) // decisions are made in the background
			visit("after")
			if b, err := v.get("203.0.200.1", firefox, "/", 300*time.Millisecond); err == nil && b == "home" {
				t.Error("the attacker is served")
			}
		})
	}
}

// On a quiet site nobody can tell whether the next address with the same
// fingerprint is the attacker again. It is asked to pass the challenge, which
// a browser does by itself, and is not held in the tarpit.
func TestVisitorAfterAnAttackerWithTheSameBrowser(t *testing.T) {
	v := newVisitors(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "home") })
	_, _ = v.get("203.0.200.1", firefox, "/.env", 300*time.Millisecond)
	if b, err := v.get("203.0.1.3", firefox, "/", 5*time.Second); err != nil || !strings.Contains(b, "Checking your browser") {
		t.Errorf("the next visitor gets %.60q, %v", b, err)
	}
	if b, err := v.get("203.0.200.1", firefox, "/", 300*time.Millisecond); err == nil {
		t.Errorf("the attacker gets %.60q", b)
	}
}

// What an allowlisted client does, such as the operator's own scanner, is not
// held against visitors who have its browser.
func TestAllowlistedClientWithTheBrowserOfVisitors(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "home")
	}))
	defer up.Close()
	cfg := scoringConfig(t, up.URL, config.ModeEnforce)
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	cfg.Allowlist.CIDRs = []string{"203.0.200.0/24"}
	srv, _ := startServer(t, cfg)
	v := &visitors{t: t, srv: srv, c: &http.Client{Timeout: 5 * time.Second}}
	defer v.c.CloseIdleConnections()
	for i := range 40 {
		if b, err := v.send("203.0.200.1", firefox, http.MethodPost, "/api/search", fmt.Sprintf(`{"q":"%s' OR %c"}`, strings.Fields("a union null admin sleep")[i%5], 'a'+i%26), 5*time.Second); err != nil {
			t.Fatalf("the scanner is stopped: %q, %v", b, err)
		}
	}
	_, _ = v.get("203.0.200.1", firefox, "/.env", 5*time.Second)
	time.Sleep(300 * time.Millisecond)
	if b, err := v.get("203.0.1.3", firefox, "/", 5*time.Second); err != nil || b != "home" {
		t.Errorf("a visitor gets %.60q, %v", b, err)
	}
	if ds, _ := srv.Deception().DecisionStore().List(context.Background(), decision.Filter{}); len(ds) > 0 {
		t.Errorf("decisions: %+v", ds)
	}
}

// The operator's own scanner is allowlisted by its address, and has the /64 of
// the office. What it does is no reason to hold the people there.
func TestScannerInTheOffice(t *testing.T) {
	const scanner, colleague = "2001:470:1:5::10", "2001:470:1:5::20"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "home")
	}))
	defer up.Close()
	cfg := scoringConfig(t, up.URL, config.ModeEnforce)
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	cfg.Allowlist.CIDRs = []string{scanner}
	srv, _ := startServer(t, cfg)
	v := &visitors{t: t, srv: srv, c: &http.Client{Timeout: 5 * time.Second}}
	defer v.c.CloseIdleConnections()
	var peak atomic.Uint64
	srv.Engine().AddObserver(ObserverFunc(func(rc *RequestContext) {
		if r, ok := rc.Annotations[AnnotationScoring].(scoring.Result); ok && rc.Client.UserAgent == firefox {
			peak.Store(max(peak.Load(), uint64(r.Score)))
		}
	}))
	_, _ = v.get(colleague, firefox, "/old-page", 5*time.Second)
	for i := range 60 {
		_, _ = v.get(scanner, "scanner/1", fmt.Sprintf("/%c%c/%c", 'a'+i%26, 'a'+i*7%26, 'a'+i/3), 5*time.Second)
	}
	time.Sleep(100 * time.Millisecond) // decisions are made afterwards
	if body, err := v.get(colleague, firefox, "/", 5*time.Second); body != "home" {
		t.Errorf("the colleague gets %.60q %v", body, err)
	}
	if peak.Load() > 0 {
		t.Errorf("the colleague scores %d", peak.Load())
	}
	if n := srv.Deception().DecisionStore().Find(decision.Filter{IncludeShadow: true}, func(d decision.Decision) bool { return !d.Exempt }, 10); len(n) > 0 {
		t.Errorf("decisions: %+v", n)
	}
}
