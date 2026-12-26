package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36"

// embeddingServer runs a site and returns a function that sends requests to it as
// a browser does: for a page of the site itself, or because of another site.
func embeddingServer(t *testing.T) (srv *Server, send func(ip, path string, version int, fetch ...string) (string, error)) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/shop") {
			_, _ = io.WriteString(w, "kettles")
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(up.Close)
	cfg := scoringConfig(t, up.URL, config.ModeEnforce)
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	srv, _ = startServer(t, cfg)
	c := &http.Client{Timeout: 300 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}
	return srv, func(ip, path string, version int, fetch ...string) (string, error) {
		req, _ := http.NewRequest(http.MethodGet, "http://"+srv.Addrs()[0].String()+path, nil)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", fmt.Sprintf(chrome, version))
		for i, name := range []string{"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User"} {
			if i < len(fetch) && fetch[i] != "" {
				req.Header.Set(name, fetch[i])
			}
		}
		for _, more := range fetch[min(4, len(fetch)):] { // other headers
			name, value, _ := strings.Cut(more, ": ")
			req.Header.Set(name, value)
		}
		resp, err := c.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
}

// A page of somebody else can have the browsers of its visitors ask for anything
// here. That is held, but not the visitors: whoever wants to keep people from a
// site would only have to put a picture somewhere.
func TestPagesOfOthersDoNotGetTheirVisitorsHeld(t *testing.T) {
	srv, send := embeddingServer(t)
	picture, frame := []string{"cross-site", "no-cors", "image"}, []string{"cross-site", "navigate", "iframe"}
	for i, how := range [][]string{picture, frame, {"cross-site", "navigate", "document"}, // sent on without a click
		{"none", "navigate", "document", "", "Sec-Purpose: prefetch"},                                    // loaded in advance
		{"", "", "", "", "Upgrade: websocket", "Connection: Upgrade", "Origin: https://kittens.example"}, // Chromium marks no WebSocket
	} {
		for _, ip := range []string{fmt.Sprintf("203.0.113.%d", 10+i), fmt.Sprintf("2001:470:1:%d::1", 10+i)} {
			_, _ = send(ip, "/.env", 142, how...)
			_, _ = send(ip, "/.git/config", 142, how...)
			held := func() bool {
				b, err := send(ip, "/shop/logo.png", 142, picture...)
				return err != nil || b != "kettles"
			}
			waitFor(t, held) // what they are made to send
			for _, own := range [][]string{{"none", "navigate", "document", "?1"}, {"same-origin", "cors", "empty"}, {"cross-site", "navigate", "document", "?1"}, nil} {
				if b, err := send(ip, "/shop", 142, own...); b != "kettles" {
					t.Errorf("%s after %v: %v gets %.60q %v", ip, how, own, b, err)
				}
			}
		}
	}
	// Bouncers cannot tell the one from the other, and the community must not
	// hear of these visitors.
	for _, d := range srv.Deception().DecisionStore().Find(decision.Filter{IncludeShadow: true}, func(d decision.Decision) bool { return d.Scope != decision.ScopeClient }, 10) {
		t.Errorf("a decision for more than that: %+v", d)
	}
}

// Where people write something for others, in a forum, an issue or a mail, they
// can put a picture there. Whoever reads it must not lose the site for that, at
// worst the pictures on it.
func TestPicturesOfOthersDoNotGetReadersHeld(t *testing.T) {
	picture := []string{"same-origin", "no-cors", "image"}
	for name, paths := range map[string][]string{"decoys": {"/.env", "/.git/config"}, "a secret file": {"/.ssh/id_rsa"}} {
		_, send := embeddingServer(t)
		for v, ip := range []string{"203.0.113.30", "2001:470:1:30::1"} {
			version := 142 + v // or the one would be asked to pass a challenge for the other
			for _, path := range paths {
				_, _ = send(ip, path, version, picture...)
			}
			waitFor(t, func() bool {
				b, err := send(ip, "/shop/logo.png", version, picture...)
				return err != nil || b != "kettles"
			})
			for _, own := range [][]string{{"none", "navigate", "document", "?1"}, {"same-origin", "cors", "empty"}, {"same-origin", "no-cors", "script"}, nil} {
				if b, err := send(ip, "/shop", version, own...); b != "kettles" {
					t.Errorf("%s: %s as %v gets %.60q %v", name, ip, own, b, err)
				}
			}
			// What the same address does itself counts all the same, and at once.
			_, _ = send(ip, paths[0], version, "none", "navigate", "document", "?1")
			waitFor(t, func() bool { b, err := send(ip, "/shop", version); return err != nil || b != "kettles" })
		}
	}
	// Whoever claims to want pictures only is held for that, with any browser.
	_, send := embeddingServer(t)
	_, _ = send("203.0.113.31", "/.env", 100, picture...)
	waitFor(t, func() bool {
		b, err := send("203.0.113.31", "/shop", 101, "none", "no-cors", "image")
		return err != nil || b != "kettles"
	})
}

// Whoever says that another site is to blame for all it does is held for that.
func TestWhoClaimsToBeEmbeddedIsHeld(t *testing.T) {
	for name, address := range map[string]func(i int) string{
		"one address": func(int) string { return "203.0.113.66" },
		"one /64":     func(i int) string { return fmt.Sprintf("2001:470:6:6::%x", i+1) },
	} {
		_, send := embeddingServer(t)
		_, _ = send(address(0), "/.env", 100, "cross-site", "no-cors", "image")
		waitFor(t, func() bool {
			b, err := send(address(1), "/shop", 101, "cross-site", "no-cors", "script") // another browser, as it says
			return err != nil || b != "kettles"
		})
		if b, err := send(address(2), "/shop", 102, "cross-site", "cors", "empty"); err == nil && b == "kettles" {
			t.Errorf("%s: a held client goes on", name)
		}
	}
	// Without the claim, all is as before.
	_, send := embeddingServer(t)
	_, _ = send("203.0.113.67", "/.env", 100, "none", "navigate", "document", "?1")
	waitFor(t, func() bool {
		b, err := send("203.0.113.67", "/shop", 100, "cross-site", "no-cors", "image")
		return err != nil || b != "kettles"
	})
}

// Whoever is held for a fingerprint is not let in for claiming that another site
// is to blame. Feeds and operators name the fingerprint as it is without that.
func TestClaimIsNoWayOut(t *testing.T) {
	srv, send := embeddingServer(t)
	keys := make(chan string, 1)
	srv.Engine().AddObserver(ObserverFunc(func(rc *RequestContext) {
		select {
		case keys <- rc.Client.CorrelationKey:
		default:
		}
	}))
	picture := []string{"cross-site", "no-cors", "image"}
	_, _ = send("198.51.100.1", "/shop", 142)
	key := <-keys
	for _, d := range []decision.Decision{{Scope: decision.ScopeCorrelation, Value: key}, {Scope: decision.ScopeClient, Value: "198.51.100.3|" + key}, {Scope: decision.ScopeClient, Value: "2001:470:1:9::/64|" + key}} {
		d.Action, d.Origin, d.CreatedAt, d.ExpiresAt = "block", decision.OriginManual, time.Now(), time.Now().Add(time.Hour)
		added, err := srv.Deception().DecisionStore().Add(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		ip := "198.51.100.3"
		if strings.Contains(d.Value, "/64") {
			ip = "2001:470:1:9::7"
		}
		for _, fetch := range [][]string{nil, picture} {
			if b, _ := send(ip, "/shop", 142, fetch...); b == "kettles" {
				t.Errorf("%s %s: let in with %v", d.Scope, d.Value, fetch)
			}
		}
		if _, err := srv.Deception().DecisionStore().Delete(t.Context(), added.ID); err != nil {
			t.Fatal(err)
		}
	}
	intel := &IntelSet{Correlation: map[string]string{"own": "feed"}, Weight: 10}
	for _, c := range []struct {
		client identity.Client
		want   float64
	}{
		{identity.Client{CorrelationKey: "own"}, 30}, {identity.Client{CorrelationKey: "x", OwnKey: "own", Embedded: true}, 30},
		{identity.Client{CorrelationKey: "x", OwnKey: "own", Embedded: true, CommonKey: true}, 20}, {identity.Client{CorrelationKey: "x"}, 20},
	} {
		if got := intel.apply(c.client, scoring.Result{Score: 20}, 40).Score; got != c.want {
			t.Errorf("%+v scores %.0f with the feed, want %.0f", c.client, got, c.want)
		}
	}
}
