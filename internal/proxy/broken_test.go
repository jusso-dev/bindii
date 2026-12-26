package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

type brokenAsk struct {
	t   *testing.T
	b   brokenEndpoints
	now time.Time
}

// ask is one request a second later than the last.
func (a *brokenAsk) ask(ip, key, method, target string, status int) bool {
	a.now = a.now.Add(time.Second)
	return a.b.note(&RequestContext{Request: httptest.NewRequest(method, target, nil), Route: "default",
		Client: identity.Client{IP: netip.MustParseAddr(ip), CorrelationKey: key}}, status, a.now)
}

// outage has three hosts with two browsers fail for more than a minute, and
// reports whether each is taken for a victim in the end.
func (a *brokenAsk) outage(target string, hosts, keys [3]string) (broken [3]bool) {
	for i := range 75 {
		broken[i%3] = a.ask(hosts[i%3], keys[i%3], "POST", target, 500)
		if broken[i%3] && i < 60 {
			a.t.Errorf("broken after %d s", i)
		}
	}
	return broken
}

func TestBrokenEndpoints(t *testing.T) {
	hosts, keys := [3]string{"203.0.113.1", "198.51.100.2", "192.0.2.3"}, [3]string{"firefox", "firefox", "safari"}
	a := &brokenAsk{t: t, now: time.Now()}
	if a.ask(hosts[0], "firefox", "GET", "/", 200); a.b.m != nil {
		t.Error("an endpoint that works is remembered")
	}
	if got := a.outage("/graphql", hosts, keys); got != [3]bool{true, true, true} {
		t.Errorf("an endpoint fails everyone: %v", got)
	}
	a.ask(hosts[0], "firefox", "GET", "/graphql", 200) // another endpoint
	for _, c := range []struct {
		status int
		want   bool
	}{{503, true}, {429, false}, {500, true}, {0, false}, {500, true}, {400, false}, {500, false}} {
		if got := a.ask(hosts[0], "firefox", "POST", "/graphql", c.status); got != c.want {
			t.Errorf("then %d: broken %t, want %t", c.status, got, c.want)
		}
	}
	for i := range 75 {
		a.ask(hosts[i%3], keys[i%3], "GET", fmt.Sprintf("/items/%d", i), 500) // one endpoint, whatever the item
	}
	if !a.ask(hosts[0], "firefox", "GET", "/items/777", 500) {
		t.Error("ids make endpoints")
	}
	a.now = a.now.Add(2 * brokenFor)
	if a.ask(hosts[0], "firefox", "GET", "/items/778", 500) {
		t.Error("broken without an error for two minutes")
	}
	for i := range 3 * maxBroken {
		a.ask(hosts[0], "firefox", "GET", "/"+string(rune('a'+i%26))+fmt.Sprintf("/x%c%c", 'a'+i/26%26, 'a'+i/676), http.StatusInternalServerError)
	}
	if len(a.b.m) > maxBroken || int(a.b.n.Load()) != len(a.b.m) {
		t.Errorf("%d endpoints remembered, counted %d", len(a.b.m), a.b.n.Load())
	}
	for i := range 3 * maxFailing {
		a.ask(fmt.Sprintf("10.0.0.%d", i), "firefox", "GET", "/full", 500)
	}
	if n := len(a.b.m["GET default /full"].hosts); n != maxFailing {
		t.Errorf("%d hosts remembered", n)
	}
}

// Errors in a row are what an attacker gets, too. Their own prove nothing, nor
// do those of other addresses with the same tool.
func TestAttackersDoNotVouchForThemselves(t *testing.T) {
	for _, c := range []struct {
		name        string
		hosts, keys [3]string
	}{
		{"one address", [3]string{"203.0.113.1", "203.0.113.1", "203.0.113.1"}, [3]string{"a", "b", "c"}},
		{"one IPv6 network", [3]string{"2001:db8::1", "2001:db8::2", "2001:db8::3"}, [3]string{"a", "b", "c"}},
		{"two addresses", [3]string{"203.0.113.1", "203.0.113.2", "203.0.113.1"}, [3]string{"a", "b", "c"}},
		{"many addresses, one tool", [3]string{"203.0.113.1", "198.51.100.2", "192.0.2.3"}, [3]string{"a", "a", "a"}},
	} {
		a := &brokenAsk{t: t, now: time.Now()}
		if got := a.outage("/search", c.hosts, c.keys); got != [3]bool{} {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// Two others who ran into one error each are no outage.
	few := &brokenAsk{t: t, now: time.Now()}
	few.ask("198.51.100.2", "firefox", "POST", "/search", 500)
	few.ask("192.0.2.3", "safari", "POST", "/search", 500)
	for range 100 {
		if few.ask("203.0.113.1", "a", "POST", "/search", 500) {
			t.Fatal("broken, because two others had an error each")
		}
	}
	// A visitor who is served is proof that the endpoint works.
	a := &brokenAsk{t: t, now: time.Now()}
	for i := range 300 {
		if a.ask(fmt.Sprintf("198.51.100.%d", i%5), fmt.Sprint(i%5), "POST", "/search", 500) {
			t.Fatalf("broken at %d, although visitors are served", i)
		}
		if i%30 == 29 {
			a.ask("203.0.113.9", "firefox", "POST", "/search", 200)
		}
	}
}

// Someone whose payloads all end in a server error, with a Host header that
// no visitor sends, was not seen from the sixth on.
func TestAttackerWithServerErrorsIsHeld(t *testing.T) {
	v := newVisitors(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	words := strings.Fields("union select from where order group having limit concat sleep benchmark cast convert char ascii substring")
	for i := range 60 {
		req, _ := http.NewRequest(http.MethodPost, "http://"+v.srv.Addrs()[0].String()+"/api/search",
			strings.NewReader(fmt.Sprintf(`{"q":"%s' %s %s(%d)"}`, words[i%16], words[(i*7+3)%16], words[(i*5+1)%16], i)))
		req.Host = "x.example"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		c := *v.c
		c.Timeout = time.Second
		resp, err := c.Do(req)
		if err != nil {
			return // the tarpit
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			return // the challenge
		}
		time.Sleep(20 * time.Millisecond) // observed in the background
	}
	t.Error("60 payloads in a row that all failed, and nothing happens")
}
