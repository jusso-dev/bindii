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
	"github.com/jusso-dev/bindii/internal/scoring"
)

type brokenAsk struct {
	b   brokenRequests
	now time.Time
}

// ask is one request a second later than the last.
func (a *brokenAsk) ask(ip, key, method, target, body string, status int) bool {
	a.now = a.now.Add(time.Second)
	r := httptest.NewRequest(method, target, nil)
	ev := &scoring.Event{Method: method}
	ev.SetText(r.URL.Path, r.URL.RawQuery, []byte(body))
	return a.b.note(&RequestContext{Request: r, Route: "default", Annotations: map[string]any{annotationEvent: ev},
		Client: identity.Client{IP: netip.MustParseAddr(ip), CorrelationKey: key}}, status, a.now)
}

// Visitors of a page whose backend is down get the same errors for the same
// requests. From the third on, they do not count.
func TestBrokenRequests(t *testing.T) {
	a := &brokenAsk{now: time.Now()}
	for i, c := range []struct {
		ip, key, target, body string
		status                int
		want                  bool
	}{
		{"203.0.113.1", "firefox", "/graphql", `{"query":"orders","user":7}`, 500, false},
		{"203.0.113.1", "firefox", "/graphql", `{"query":"orders","user":7}`, 500, false},
		{"198.51.100.2", "firefox", "/graphql", `{"query":"orders","user":12}`, 500, false},
		{"192.0.2.3", "safari", "/graphql", `{"query":"orders","user":5}`, 500, true},
		{"203.0.113.1", "firefox", "/graphql", `{"query":"orders","user":7}`, 500, true},
		{"203.0.113.1", "firefox", "/graphql", `{"query":"orders","user":7}`, 501, true},
		{"203.0.113.1", "firefox", "/graphql", `{"query":"orders","user":7}`, 400, false},  // about what was sent
		{"203.0.113.1", "firefox", "/graphql", `{"query":"profile","user":7}`, 500, false}, // another part of the page
		{"203.0.113.1", "firefox", "/search", `{"query":"orders","user":7}`, 500, false},
	} {
		if got := a.ask(c.ip, c.key, "POST", c.target, c.body, c.status); got != c.want {
			t.Errorf("%d: %+v: %t", i, c, got)
		}
	}
	if a.ask("203.0.113.1", "firefox", "PUT", "/graphql", `{"query":"orders","user":7}`, 500) {
		t.Error("another method is the same request")
	}
	a.now = a.now.Add(failingFor + time.Minute)
	if a.ask("203.0.113.1", "firefox", "POST", "/graphql", `{"query":"orders","user":7}`, 500) {
		t.Error("what was long ago still counts")
	}
	for i := range maxFailing + 100 {
		a.ask("203.0.113.1", "firefox", "GET", "/", fmt.Sprintf("%c%c%c", 'a'+i%26, 'a'+i/26%26, 'a'+i/676), 500)
	}
	if n := len(a.b.m); n != maxFailing {
		t.Errorf("%d requests remembered", n)
	}
	for i := range 3 * maxFailingHosts {
		a.ask(fmt.Sprintf("10.0.0.%d", i), "firefox", "GET", "/full", "", 500)
	}
	if !a.ask("10.0.1.1", "safari", "GET", "/full", "", 500) {
		t.Error("many hosts, and not known to fail")
	}
	for _, f := range a.b.m {
		if len(f.hosts) > maxFailingHosts {
			t.Fatalf("%d hosts remembered", len(f.hosts))
		}
	}
	if (&brokenRequests{}).note(&RequestContext{Request: httptest.NewRequest("GET", "/", nil)}, 500, a.now) {
		t.Error("broken, without an event")
	}
}

// Errors are what an attacker gets, too, with any number of addresses. What
// they try has not been sent by anyone else.
func TestAttackersDoNotVouchForThemselves(t *testing.T) {
	for _, c := range []struct {
		name        string
		hosts, keys []string
	}{
		{"one address", []string{"203.0.113.1"}, []string{"a", "b", "c"}},
		{"one IPv6 network", []string{"2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4"}, []string{"a", "b", "c"}},
		{"two addresses", []string{"203.0.113.1", "203.0.113.2"}, []string{"a", "b", "c"}},
		{"many addresses, one tool", []string{"203.0.113.1", "198.51.100.2", "192.0.2.3", "192.0.2.4"}, []string{"a"}},
	} {
		a := &brokenAsk{now: time.Now()}
		for i := range 60 { // the same all the time
			if a.ask(c.hosts[i%len(c.hosts)], c.keys[i%len(c.keys)], "POST", "/search", "q=1' or", 500) {
				t.Errorf("%s: let off at %d", c.name, i)
				break
			}
		}
	}
	a := &brokenAsk{now: time.Now()}
	for i := range 300 { // from everywhere, with everything, but something new each time
		if a.ask(fmt.Sprintf("198.51.100.%d", i%50), fmt.Sprint(i%7), "POST", "/search", fmt.Sprintf("q=%c%c' or", 'a'+i%26, 'a'+i/26), 500) {
			t.Fatalf("let off at %d", i)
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
