package scenario

import (
	"fmt"
	"testing"
	"time"
)

// Where most is accepted, what validation refuses is left out, and what is not
// there, but nothing else.
func TestRotationLeavesOutOnlyForms(t *testing.T) {
	for name, c := range map[string]struct {
		path, body string // with a number
		status     int
		want       bool
	}{
		"validation": {"/api/orders", `{"name":"%s %d"}`, 422, false},
		"not there":  {"/api/orders", `{"name":"%s %d"}`, 404, false},
		"forbidden":  {"/api/orders", `{"name":"%s %d"}`, 403, true},
		"a password": {"/api/orders", `{"user":"%s","password":"guess-%d"}`, 422, true},
		"a trick":    {"/api/orders", `{"name":"%%2527%%2520uN/**/iOn sE/**/lEcT %s %d"}`, 422, true},
	} {
		e, got, at := bundled(t), false, time.Duration(0)
		ask := func(ip string, status int, body string) {
			x := ev(ip, at, c.path, status)
			x.Method, x.ContentType, x.Took, x.Known = "POST", "application/json", 20*time.Millisecond, true
			x.Client.CorrelationKey = "the browser of all"
			x.SetText(c.path, "", []byte(body))
			x.SetStatus(status)
			for _, m := range run(e, x) {
				got = got || m.Scenario == "bindii/agentic-proxy-rotation"
			}
			at += 3 * time.Second
		}
		for i := range 30 {
			ip := fmt.Sprint("192.0.2.", 1+i%15)
			for g := range 3 {
				ask(ip, 201, fmt.Sprintf(`{"name":"%s %d"}`, kitchen[(i+g)%24], g))
			}
			ask(ip, c.status, fmt.Sprintf(c.body, kitchen[i%24]+kitchen[i*7%24], i))
		}
		if got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// Where an address gets nearly all that it asks the site for, a page that is not
// for it is left out, wherever that is, but not what makes the application fail.
func TestRotationLeavesOutWhatHappensNowAndThen(t *testing.T) {
	for name, c := range map[string]struct {
		body   string // with a number
		status int
		want   bool
	}{
		"forbidden":          {`{"name":"%s %d"}`, 403, false},
		"an expired form":    {`{"name":"%s %d"}`, 419, false},
		"an error":           {`{"name":"%s %d"}`, 500, true},
		"a password":         {`{"user":"%s","password":"guess-%d"}`, 403, true},
		"forbidden, a trick": {`{"name":"%%2527%%2520uN/**/iOn sE/**/lEcT %s %d"}`, 403, true},
	} {
		e, got, at := bundled(t), false, time.Duration(0)
		ask := func(ip, method, path string, status int, body string) {
			x := ev(ip, at, path, status)
			x.Method, x.ContentType, x.Took, x.Known = method, "application/json", 20*time.Millisecond, true
			x.Client.CorrelationKey = "the browser of all"
			x.SetText(path, "", []byte(body))
			x.SetStatus(status)
			for _, m := range run(e, x) {
				got = got || m.Scenario == "bindii/agentic-proxy-rotation"
			}
			at += time.Second
		}
		for i := range 45 {
			ip := fmt.Sprint("192.0.2.", 1+i%15)
			for g := range 9 {
				ask(ip, "GET", fmt.Sprint("/pages/", kitchen[(i+g)%24]), 200, "")
			}
			ask(ip, "POST", "/api/orders", c.status, fmt.Sprintf(c.body, kitchen[i%24]+kitchen[i*7%24], i))
		}
		if got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}
