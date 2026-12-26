package proxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
)

// passServer has an application behind it, and a challenge for an address.
func passServer(t *testing.T, ip string, change func(*config.Config)) (*Server, *clientRecorder) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app") }))
	t.Cleanup(up.Close)
	cfg := identityConfig(t, up.URL)
	cfg.Mode = config.ModeEnforce
	cfg.Scoring.Enabled = false
	cfg.Challenge.Difficulty = 8
	change(&cfg)
	srv, rec := startServer(t, cfg)
	if _, err := srv.Deception().DecisionStore().Add(t.Context(), decision.Decision{Scope: decision.ScopeIP, Value: ip, Action: "challenge",
		Origin: decision.OriginManual, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return srv, rec
}

var nonceField = regexp.MustCompile(`name="nonce" value="([^"]+)"`)

// solution is the form that the page posts for a visitor.
func solution(t *testing.T, page string) string {
	t.Helper()
	m := nonceField.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no challenge in %.200q", page)
	}
	return url.Values{"nonce": {m[1]}, "counter": {solve(m[1], 8)}, "return": {"/"}}.Encode()
}

// wire is one HTTP/1.1 connection, with headers in the order they are given.
type wire struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dialWire(t *testing.T, addr string) *wire {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &wire{t, c, bufio.NewReader(c)}
}

func (w *wire) send(line, headers, body string) (*http.Response, string) {
	w.t.Helper()
	_ = w.c.SetDeadline(time.Now().Add(10 * time.Second))
	if body != "" {
		headers += fmt.Sprintf("Content-Type: application/x-www-form-urlencoded\nContent-Length: %d\n", len(body))
	}
	_, _ = io.WriteString(w.c, line+" HTTP/1.1\r\nHost: shop.example\r\n"+strings.ReplaceAll(headers, "\n", "\r\n")+"\r\n"+body)
	resp, err := http.ReadResponse(w.r, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	return resp, string(b)
}

const (
	chromeUA  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	chromeH1  = "Connection: keep-alive\nUser-Agent: " + chromeUA + "\nAccept: text/html\nAccept-Encoding: gzip\nAccept-Language: en-AU\n"
	firefoxH1 = "User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0\nAccept: text/html\nAccept-Language: en-AU\nAccept-Encoding: gzip\nConnection: keep-alive\n"
)

// A browser has several connections. The ones it opens after the challenge
// begin with a request that has a cookie, the pass.
func TestPassHoldsOnANewConnection(t *testing.T) {
	srv, _ := passServer(t, "127.0.0.1", func(*config.Config) {})
	addr := srv.Addrs()[0].String()
	first := dialWire(t, addr)
	_, page := first.send("GET /", chromeH1, "")
	resp, _ := first.send("POST "+challengePath, chromeH1, solution(t, page))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("solution: %d", resp.StatusCode)
	}
	cookie := "Cookie: " + strings.SplitN(resp.Header.Get("Set-Cookie"), ";", 2)[0] + "\n"
	for name, w := range map[string]*wire{"first connection": first, "second connection": dialWire(t, addr)} {
		if resp, body := w.send("GET /", chromeH1+cookie, ""); body != "app" {
			t.Errorf("%s: %d %.60q", name, resp.StatusCode, body)
		}
	}
	if resp, _ := dialWire(t, addr).send("GET /", "User-Agent: python-requests/2.32\nAccept: */*\n"+cookie, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("the pass is good for a script: %d", resp.StatusCode)
	}
}

// A load balancer keeps connections and sends the requests of any visitor on
// any of them. What the first request on one looked like, or how the load
// balancer does TLS, says nothing about the others.
func TestVisitorsShareTheConnectionsOfALoadBalancer(t *testing.T) {
	srv, rec := passServer(t, "203.0.113.9", func(c *config.Config) { c.Server.TrustedProxies = []string{"127.0.0.1"} })
	addr := srv.Addrs()[0].String()
	from := func(ip string) string { return "X-Forwarded-For: " + ip + "\n" }
	var conns []*wire
	for i, first := range []string{chromeH1, firefoxH1, "Accept: */*\nUser-Agent: curl/8.17\n", "Cookie: a=b\n" + firefoxH1} {
		w := dialWire(t, addr)
		w.send("GET /", first+from(fmt.Sprintf("198.51.100.%d", i+1)), "")
		conns = append(conns, w)
	}
	_, page := conns[0].send("GET /", chromeH1+from("203.0.113.9"), "")
	resp, _ := conns[1].send("POST "+challengePath, chromeH1+from("203.0.113.9"), solution(t, page))
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("solution on another connection: %d", resp.StatusCode)
	}
	cookie := "Cookie: " + strings.SplitN(resp.Header.Get("Set-Cookie"), ";", 2)[0] + "\n"
	keys := map[string]bool{}
	for i, w := range conns {
		n := rec.count()
		if resp, body := w.send("GET /", chromeH1+cookie+from("203.0.113.9"), ""); body != "app" {
			t.Errorf("connection %d: %d %.60q", i+1, resp.StatusCode, body)
		}
		c := rec.after(t, n)
		keys[c.CorrelationKey] = true
	}
	if len(keys) != 1 {
		t.Errorf("one visitor has %d correlation keys, depending on the connection", len(keys))
	}
}

// Behind a load balancer that encrypts again, the TLS handshake is its own.
func TestHandshakeOfALoadBalancerIsNobodys(t *testing.T) {
	for _, header := range []string{"", "X-JA4"} {
		srv, rec := passServer(t, "203.0.113.9", func(c *config.Config) {
			c.Server.TrustedProxies = []string{"127.0.0.1"}
			c.Identity.JA4Header = header
		})
		const real = "t13d1516h2_8daaf6152771_02713d6af862"
		lb := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}} // #nosec G402 -- test
		req, _ := http.NewRequest(http.MethodGet, "https://"+srv.Addrs()[1].String()+"/", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.1")
		req.Header.Set("X-JA4", real)
		n := rec.count()
		resp, err := lb.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		want := map[string]string{"": "", "X-JA4": real}[header]
		if c := rec.after(t, n); c.JA4 != want || c.H2Fingerprint != "" || c.IP.String() != "198.51.100.1" {
			t.Errorf("header %q: JA4 %q, HTTP/2 %q", header, c.JA4, c.H2Fingerprint)
		}
	}
}

// A browser opens a WebSocket on a connection of its own, which it does not
// offer HTTP/2 on. Its handshake has another JA4.
func TestPassHoldsForAWebSocket(t *testing.T) {
	srv, _ := passServer(t, "127.0.0.1", func(*config.Config) {})
	base := "https://" + srv.Addrs()[1].String()
	client := func(c *tls.Config) *http.Client {
		c.InsecureSkipVerify = true
		return &http.Client{Transport: &http.Transport{TLSClientConfig: c, ForceAttemptHTTP2: c.NextProtos == nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	page := client(&tls.Config{}) // #nosec G402 -- test
	do := func(c *http.Client, method, path, body, cookie string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		req.Header.Set("User-Agent", chromeUA)
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	resp, body := do(page, http.MethodGet, "/", "", "")
	if resp.ProtoMajor != 2 {
		t.Fatalf("the page came over %s", resp.Proto)
	}
	resp, _ = do(page, http.MethodPost, challengePath, solution(t, body), "")
	cookie := strings.SplitN(resp.Header.Get("Set-Cookie"), ";", 2)[0]
	socket := client(&tls.Config{NextProtos: []string{"http/1.1"}})                                                                  // #nosec G402 -- test
	script := client(&tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}}) // #nosec G402 -- test
	for name, c := range map[string]struct {
		client *http.Client
		want   string
	}{"page": {page, "app"}, "WebSocket": {socket, "app"}, "script that has copied the user agent and the cookie": {script, ""}} {
		if _, body := do(c.client, http.MethodGet, "/", "", cookie); (body == "app") != (c.want == "app") {
			t.Errorf("%s: %.60q", name, body)
		}
	}
}

// The page is on one host and its API on another, as with app.example and
// api.example. The cookie belongs to the page's host. What a script asks of the
// other often has no cookies, and a preflight never has.
func TestPassHoldsForTheAPIOnAnotherHost(t *testing.T) {
	srv, _ := passServer(t, "127.0.0.1", func(*config.Config) {})
	addr := srv.Addrs()[0].String()
	page := dialWire(t, addr)
	api := func(headers string) int {
		resp, _ := dialWire(t, addr).send("OPTIONS /v1/orders", headers+"Origin: https://app.example\nAccess-Control-Request-Method: PUT\n", "")
		return resp.StatusCode
	}
	if s := api(chromeH1); s != http.StatusForbidden {
		t.Fatalf("before the challenge: %d", s)
	}
	_, form := page.send("GET /", chromeH1, "")
	resp, _ := page.send("POST "+challengePath, chromeH1, solution(t, form))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("solution: %d", resp.StatusCode)
	}
	if s := api(chromeH1); s != http.StatusOK {
		t.Errorf("after the challenge: %d", s)
	}
	if s := api("User-Agent: python-requests/2.32\n"); s != http.StatusForbidden {
		t.Errorf("a script at the same address: %d", s)
	}
}

// The memory of who has passed ends with the pass, and has a limit.
func TestRememberedPasses(t *testing.T) {
	cfg := config.Defaults()
	ch := NewChallenger([]byte("0123456789abcdef0123456789abcdef"), &cfg)
	now := time.Now()
	ch.now = func() time.Time { return now }
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	owner := clientFor("203.0.113.60")
	r.AddCookie(ch.passCookie(owner, false))
	bare := httptest.NewRequest(http.MethodGet, "/", nil)
	if ch.Passed(bare, owner) || !ch.Passed(r, owner) || !ch.Passed(bare, owner) {
		t.Error("a pass is to be remembered once it has been shown")
	}
	if ch.Passed(bare, clientFor("203.0.113.61")) {
		t.Error("another address has passed")
	}
	now = now.Add(cfg.Challenge.PassDuration.D() + 2*time.Second)
	if ch.Passed(r, owner) || ch.Passed(bare, owner) {
		t.Error("passed after the end of the pass")
	}
	for i := range maxPassed + 10 {
		ch.remember(clientFor(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)), now.Unix()+60)
	}
	if n := len(ch.passed); n != maxPassed || ch.n != n {
		t.Errorf("%d remembered, counted %d", n, ch.n)
	}
	if ch.remember(owner, now.Unix()+60); !ch.Passed(bare, owner) || ch.n != maxPassed {
		t.Errorf("a visitor who passes when %d have is not remembered", ch.n)
	}
	now = now.Add(2 * time.Minute)
	ch.remember(owner, now.Unix()+60)
	ch.remember(clientFor("203.0.113.62"), now.Unix()+60)
	if n := len(ch.passed); n != 2 || ch.n != n || !ch.Passed(bare, owner) {
		t.Errorf("%d remembered, counted %d, when the others have ended", n, ch.n)
	}
}

// One address can claim to be any number of browsers. It took the place of
// everyone else, and each request with a pass looked through all of them.
func TestOneAddressHasFewPasses(t *testing.T) {
	cfg := config.Defaults()
	ch := NewChallenger([]byte("0123456789abcdef0123456789abcdef"), &cfg)
	attacker, until := clientFor("198.51.100.7"), time.Now().Add(time.Hour).Unix()
	for i := range 1000 {
		attacker.UserAgent = fmt.Sprintf("agent%d/1", i)
		ch.remember(attacker, until)
		if !ch.remembered(attacker) {
			t.Fatalf("browser %d is not remembered", i)
		}
	}
	if len(ch.passed) != 1 || ch.n != maxPassedHost {
		t.Errorf("%d passes for %d hosts", ch.n, len(ch.passed))
	}

	// Those that have ended go first.
	now := time.Now().Add(48 * time.Hour)
	ch.now = func() time.Time { return now }
	for i := range maxPassedHost {
		attacker.UserAgent = fmt.Sprintf("today%d/1", i)
		ch.remember(attacker, now.Unix()+3600)
	}
	for i := range maxPassedHost {
		if attacker.UserAgent = fmt.Sprintf("today%d/1", i); !ch.remembered(attacker) {
			t.Fatalf("browser %d of today is forgotten, and there are passes that ended yesterday", i)
		}
	}
	if ch.n != maxPassedHost || len(ch.passed[bound0(attacker)]) != maxPassedHost {
		t.Errorf("%d passes, counted %d", len(ch.passed[bound0(attacker)]), ch.n)
	}
}

func bound0(c identity.Client) netip.Prefix { host, _ := bound(c); return host }

// A load balancer that speaks HTTP/3 sends the JA4 of each connection, and a
// browser offers other ciphers over QUIC than over TCP. It uses both for one
// page, and TCP alone for a WebSocket.
func TestPassHoldsAcrossHTTP3(t *testing.T) {
	cfg := config.Defaults()
	cfg.Challenge.Difficulty = 8
	ch := NewChallenger([]byte("0123456789abcdef0123456789abcdef"), &cfg)
	client := func(ja4, source string) identity.Client {
		c := clientFor("203.0.113.60")
		c.UserAgent, c.JA4, c.IPSource = chromeUA, ja4, source
		return c
	}
	const tcp, quic = "t13d1516h2_8daaf6152771_02713d6af862", "q13d0312h3_55b375c5d22e_06cda9e17597"
	for _, source := range []string{identity.SourceXForwardedFor, identity.SourceForwarded} {
		page, solution := client(tcp, source), client(quic, source)
		nonce := ch.nonce(page, 8)
		if !ch.verify(solution, nonce, solve(nonce, 8)) {
			t.Errorf("%s: a page over HTTP/2, and its solution over HTTP/3 is refused", source)
		}
		r := httptest.NewRequest(http.MethodGet, "/socket", nil)
		r.AddCookie(ch.passCookie(solution, true))
		if !ch.hasPass(r, page) {
			t.Errorf("%s: the pass from HTTP/3 is not good for a WebSocket", source)
		}
		script := page
		script.UserAgent = "python-requests/2.32"
		if ch.hasPass(r, script) {
			t.Errorf("%s: the pass is good for a script", source)
		}
	}
	// A connection to Bindii itself does show what is at the other end.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(ch.passCookie(client(tcp, identity.SourceRemoteAddr), true))
	if ch.hasPass(r, client("t13d1516h2_0123456789ab_02713d6af862", identity.SourceRemoteAddr)) {
		t.Error("the pass is good for a client with other ciphers")
	}
}

// Without scoring, nobody told the scenarios that Bindii had answered. The
// parts of a page behind the challenge looked refused by the application.
func TestChallengedVisitorWithoutScoring(t *testing.T) {
	const ip = "203.0.113.9"
	srv, _ := passServer(t, ip, func(c *config.Config) { c.Server.TrustedProxies = []string{"127.0.0.1"} })
	rec := &matchRecorder{}
	srv.Scenarios().AddSink(rec)
	w := dialWire(t, srv.Addrs()[0].String())
	for i := range 40 {
		if resp, _ := w.send(fmt.Sprintf("GET /api/%c%c", 'a'+i%26, 'a'+i/26), chromeH1+"X-Forwarded-For: "+ip+"\n", ""); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("no challenge: %d", resp.StatusCode)
		}
	}
	waitFor(t, func() bool { return srv.Scenarios().Engine.Stats().Events >= 40 })
	if m := rec.names(); len(m) > 0 {
		t.Errorf("a visitor who was only shown the challenge matched %v", m)
	}
}
