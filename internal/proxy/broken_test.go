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
	b   brokenRequests
	now time.Time
}

// brokenRequest is a request whose body has been inspected.
func brokenRequest(ip, method, target, body string) *RequestContext {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	return &RequestContext{Request: r, Route: "default", Client: identity.Client{IP: netip.MustParseAddr(ip)}, bodyRead: true, bodyPrefix: []byte(body), maxBody: 64 << 10}
}

// ask is one request a second later than the last.
func (a *brokenAsk) ask(ip, method, target, body string, status int) bool {
	a.now = a.now.Add(time.Second)
	return a.b.note(brokenRequest(ip, method, target, body), status, a.now)
}

// Visitors of a page whose backend is down get the same errors for the same
// requests. From the third on, they do not count.
func TestBrokenRequests(t *testing.T) {
	a := &brokenAsk{now: time.Now()}
	for i, c := range []struct {
		ip, target, body string
		status           int
		want             bool
	}{
		{"203.0.113.1", "/graphql", `{"query":"orders","user":7}`, 500, false},
		{"203.0.113.1", "/graphql", `{"query":"orders","user":7}`, 500, false},
		{"198.51.100.2", "/graphql", `{"query":"orders","user":12}`, 500, false},
		{"192.0.2.3", "/graphql", `{"query":"orders","user":5}`, 500, true},
		{"203.0.113.1", "/graphql", `{"query":"orders","user":7}`, 500, true},
		{"203.0.113.1", "/graphql", `{"query":"orders","user":7}`, 501, true},
		{"203.0.113.1", "/graphql", `{"query":"orders","user":7}`, 400, false},  // about what was sent
		{"203.0.113.1", "/graphql", `{"query":"profile","user":7}`, 500, false}, // another part of the page
		{"203.0.113.1", "/search", `{"query":"orders","user":7}`, 500, false},
	} {
		if got := a.ask(c.ip, "POST", c.target, c.body, c.status); got != c.want {
			t.Errorf("%d: %+v: %t", i, c, got)
		}
	}
	if a.ask("203.0.113.1", "PUT", "/graphql", `{"query":"orders","user":7}`, 500) {
		t.Error("another method is the same request")
	}
	a.now = a.now.Add(failingFor + time.Minute)
	if a.ask("203.0.113.1", "POST", "/graphql", `{"query":"orders","user":7}`, 500) {
		t.Error("what was long ago still counts")
	}
	site := brokenRequest("203.0.113.1", "GET", "/", "")
	site.Route = "other.example/"
	a.ask("203.0.113.1", "GET", "/", "", 200)
	if a.b.note(site, 500, a.now) {
		t.Error("another site is the same request")
	}
	for i := range maxFailing + 100 {
		a.ask("203.0.113.1", "GET", "/", fmt.Sprintf("%c%c%c", 'a'+i%26, 'a'+i/26%26, 'a'+i/676), 500)
	}
	if n := len(a.b.failed); n != maxFailing {
		t.Errorf("%d requests remembered", n)
	}
	for i := range 3*maxFailingHosts + 1 {
		a.ask(fmt.Sprintf("10.0.0.%d", i), "GET", "/full", "", 500)
	}
	if !a.ask("10.0.1.1", "GET", "/full", "", 500) {
		t.Error("many hosts, and not known to fail")
	}
	for _, f := range a.b.failed {
		if len(f.hosts) > maxFailingHosts {
			t.Fatalf("%d hosts remembered", len(f.hosts))
		}
	}
}

// What worked before is not to blame when it fails, for whoever sends it: the
// first visitor of an outage has nobody to compare with.
func TestRequestsThatWorkedBefore(t *testing.T) {
	a := &brokenAsk{now: time.Now()}
	const page, visitor = `{"query":"orders","user":7}`, "203.0.113.1"
	a.ask("198.51.100.2", "POST", "/graphql", `{"query":"orders","user":12}`, 200)
	for i := range 2 {
		if !a.ask(visitor, "POST", "/graphql", page, 500) {
			t.Errorf("what worked for another visitor counts, time %d", i+1)
		}
	}
	if a.ask(visitor, "POST", "/graphql", page, 400) {
		t.Error("a request that is refused is let off")
	}
	for name, body := range map[string]string{"another request": `{"query":"orders' or","user":7}`, "with a quote": `{"query":"orders'","user":7}`, "refused before": `{"query":"profile"}`} {
		a.ask("198.51.100.2", "POST", "/graphql", `{"query":"profile"}`, 422)
		a.ask("198.51.100.2", "POST", "/graphql", `{"query":"profile"}`, 0)
		if a.ask(visitor, "POST", "/graphql", body, 500) {
			t.Errorf("%s has worked", name)
		}
	}
	word := func(i int) string { return fmt.Sprintf("%c%c%c%c", 'a'+i%26, 'a'+i/26%26, 'a'+i/676%26, 'a'+i/17576) }
	for i := range maxWorked { // with other requests, it is remembered
		a.ask(visitor, "GET", "/", word(i), 200)
	}
	if !a.ask(visitor, "POST", "/graphql", page, 500) {
		t.Errorf("forgotten after %d others", maxWorked)
	}
	for i := range 2 * maxWorked {
		a.ask(visitor, "GET", "/more", word(i), 200)
	}
	if n := len(a.b.worked.cur) + len(a.b.worked.old); n > 2*maxWorked {
		t.Errorf("%d remembered", n)
	}
}

// What has not been looked at could be anything.
func TestOnlyKnownRequestsAreCompared(t *testing.T) {
	const body = `{"query":"orders"}`
	long := strings.Repeat("a", maxCompared+1)
	for name, c := range map[string]struct {
		change func(*RequestContext)
		want   bool
	}{
		"as it is":         {func(*RequestContext) {}, true},
		"chunked":          {func(rc *RequestContext) { rc.Request.ContentLength = -1 }, true},
		"not inspected":    {func(rc *RequestContext) { rc.bodyRead, rc.bodyPrefix = false, nil }, false},
		"has no body":      {func(rc *RequestContext) { rc.bodyRead, rc.bodyPrefix, rc.Request.ContentLength = false, nil, 0 }, true},
		"goes on":          {func(rc *RequestContext) { rc.Request.ContentLength++ }, false},
		"goes on, chunked": {func(rc *RequestContext) { rc.Request.ContentLength, rc.maxBody = -1, int64(len(body)) }, false},
		"long":             {func(rc *RequestContext) { rc.bodyPrefix, rc.Request.ContentLength = []byte(long), int64(len(long)) }, false},
		"long query":       {func(rc *RequestContext) { rc.Request.URL.RawQuery = long }, false},
		"cut off":          {func(rc *RequestContext) { rc.bodyErr = ErrClientBody }, false},
	} {
		var b brokenRequests
		rc := brokenRequest("203.0.113.1", "POST", "/graphql", body)
		c.change(rc)
		b.note(rc, 200, time.Now())
		if got := b.note(rc, 500, time.Now()); got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// Errors are what an attacker gets, too, with any number of addresses. What
// they try has not been sent by anyone else.
func TestAttackersDoNotVouchForThemselves(t *testing.T) {
	for name, hosts := range map[string][]string{
		"one address":      {"203.0.113.1"},
		"one IPv6 network": {"2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4"},
		"two addresses":    {"203.0.113.1", "203.0.113.2"},
	} {
		a := &brokenAsk{now: time.Now()}
		for i := range 60 { // the same all the time
			if a.ask(hosts[i%len(hosts)], "POST", "/search", "q=1' or", 500) {
				t.Errorf("%s: let off at %d", name, i)
				break
			}
		}
	}
	a := &brokenAsk{now: time.Now()}
	for i := range 300 { // from everywhere, but something new each time
		if a.ask(fmt.Sprintf("198.51.100.%d", i%50), "POST", "/search", fmt.Sprintf("q=%c%c' or", 'a'+i%26, 'a'+i/26), 500) {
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
