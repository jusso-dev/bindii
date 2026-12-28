package scenario

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// While part of an application is down, or a page does not fit it any longer,
// all that the page asks for fails: a dozen different queries at once. Its
// visitors must not be held up on top of that. Whoever tries things out goes on
// with new ones, one after the other or in batches.
func TestPagesDuringAnOutage(t *testing.T) {
	modeltest.Simulation(t)
	words := strings.Fields("viewer cart orders reviews products banners stock prices wishlist messages badges stores offers search menu footer profile address coupons returns")
	query := func(i int, unique bool) string {
		w := func(k int) string { return words[(i*7+k*3+i/20)%20] }
		arg := "first"
		if unique {
			arg = fmt.Sprintf("after%c%c%c", 'a'+i%26, 'a'+i/26%26, 'a'+i*7%26)
		}
		return fmt.Sprintf(`{"query":"query %s%s { %s(%s: 10) { id %s { name %s } } }"}`, w(0), w(1), w(2), arg, w(3), w(4))
	}
	for name, c := range map[string]struct {
		atOnce, times int
		every, gap    time.Duration
		took          time.Duration // until a request is answered
		status        int
		new           bool // each time, not only the first
		within        int  // requests until a scenario acts, 0 if none does
	}{
		"visitor looks at six pages":            {10, 6, 8 * time.Second, 8 * time.Millisecond, 90 * time.Millisecond, 500, true, 0},
		"page that waits in vain":               {10, 6, 40 * time.Second, 50 * time.Millisecond, 30 * time.Second, 500, true, 0},
		"page that is out of date":              {10, 6, 8 * time.Second, 8 * time.Millisecond, 90 * time.Millisecond, 400, true, 0},
		"dashboard refreshes":                   {20, 30, 10 * time.Second, 4 * time.Millisecond, 90 * time.Millisecond, 500, false, 0},
		"dashboard over HTTP/1.1":               {20, 30, 10 * time.Second, 15 * time.Millisecond, 90 * time.Millisecond, 500, false, 0},
		"dashboard with wrong queries":          {20, 30, 5 * time.Second, 4 * time.Millisecond, 90 * time.Millisecond, 400, false, 0},
		"attacker, one after the other":         {1, 60, 2 * time.Second, 0, 50 * time.Millisecond, 400, true, 15},
		"attacker next door, 700 a second":      {1, 300, 1500 * time.Microsecond, 0, time.Millisecond, 400, true, 15},
		"attacker, 40 at a time without pause":  {1, 600, 5 * time.Millisecond, 0, 200 * time.Millisecond, 400, true, 160},
		"attacker, five at a time":              {5, 30, 5 * time.Second, 5 * time.Millisecond, 90 * time.Millisecond, 400, true, 50},
		"attacker, twenty at a time":            {20, 30, 10 * time.Second, 4 * time.Millisecond, 90 * time.Millisecond, 400, true, 100},
		"attacker, twenty at a time, 500 again": {20, 30, 10 * time.Second, 4 * time.Millisecond, 90 * time.Millisecond, 500, true, 100},
	} {
		e := bundled(t)
		s := scoring.NewEngine(scoring.DefaultSettings(), scoring.Options{SessionSalt: []byte("test")})
		at := time.Now().Add(-10 * time.Minute)
		n, acts, best := 0, 0, scoring.Result{}
		chased := false // each counts for itself, however fast the requests come
		for i := range c.times {
			for k := range c.atOnce {
				n++
				q := query(k, false)
				if c.new {
					q = query(i*c.atOnce+k, true)
				}
				x := scoring.Event{Time: at.Add(time.Duration(k) * c.gap), Took: c.took, Method: "POST", ContentType: "application/json", Status: c.status}
				x.SetText("/graphql", "", []byte(q))
				x.Client.IP, x.Client.CorrelationKey, x.Client.UserAgent = ev("198.51.100.77", 0, "/", 0).Client.IP, "browser", "Mozilla/5.0"
				if r := s.Score(&x); r.Score > best.Score {
					best = r
				}
				s.ObserveSync(x)
				got := acted(e.Process(&x, 0))
				if len(got) > 0 && acts == 0 {
					acts = n
				}
				chased = chased || slices.Contains(got, "bindii/agentic-error-feedback-chase")
			}
			at = at.Add(c.every)
		}
		if c.within == 0 && acts > 0 || c.within > 0 && (acts == 0 || acts > c.within) {
			t.Errorf("%s: acted on after %d requests, want %d at most, and none if 0", name, acts, c.within)
		}
		if c.within > 0 && c.every <= 2*time.Second && !chased {
			t.Errorf("%s: %d requests, and no error-feedback-chase", name, n)
		}
		if limit := scoring.DefaultSettings().Thresholds.Challenge; c.within == 0 && best.Score >= limit {
			t.Errorf("%s: score %.0f, %v", name, best.Score, best.Reasons)
		}
		_ = s.Close(t.Context())
	}
}

// An application that refuses or fails for one path after another is no reason to
// hold the programs and people that use it, although they get as many errors as
// somebody who looks for its files. Copying folders is one: a WebDAV server
// answers 405 if a folder is there already, and rclone creates it to be sure.
func TestRefusedPathsAreNoEnumeration(t *testing.T) {
	type request struct {
		method, path, query, contentType, body string
		status                                 int
	}
	name := func(i int) string { return kitchen[i%24] + "-" + kitchen[(i*7+i/24)%24] }
	one := func(method, before, after, query, contentType string, status int) func(i int) []request {
		return func(i int) []request {
			return []request{{method, before + name(i) + after, query, contentType, `{"name":"` + name(i*3) + `"}`, status}}
		}
	}
	for what, c := range map[string]struct {
		send          func(i int) []request
		atOnce, times int
		every         time.Duration
	}{
		"files are copied into folders that exist": {func(i int) []request {
			return []request{{"MKCOL", "/dav/" + name(i) + "/", "", "", "", 405}, {"PUT", "/dav/" + name(i) + "/notes.odt", "", "", "", 201}}
		}, 1, 60, 500 * time.Millisecond},
		"the same with Nextcloud": {func(i int) []request {
			return []request{{"MKCOL", "/remote.php/dav/files/sam/" + name(i) + "/", "", "", "", 405}, {"PUT", "/remote.php/dav/files/sam/" + name(i) + "/notes.odt", "", "", "", 201}}
		}, 1, 60, 500 * time.Millisecond},
		"a server without locks": {func(i int) []request {
			return []request{{"LOCK", "/dav/" + name(i) + ".odt", "", "text/xml", "<lockinfo/>", 501}, {"PUT", "/dav/" + name(i) + ".odt", "", "", "", 201}}
		}, 1, 60, 500 * time.Millisecond},
		"photos are copied to a full disk":         {one("PUT", "/dav/files/", ".heic", "", "", 500), 1, 200, 400 * time.Millisecond},
		"files are deleted on a full disk":         {one("DELETE", "/dav/files/", ".odt", "", "", 500), 1, 60, 500 * time.Millisecond},
		"a backup in parts to a full disk":         {one("POST", "/backup/", ".odt", "uploads=", "", 500), 1, 60, 500 * time.Millisecond},
		"an import that the application refuses":   {one("PATCH", "/api/products/", "", "", asJSON, 422), 1, 60, 400 * time.Millisecond},
		"another, with POST":                       {one("POST", "/api/products/", "/images", "", asJSON, 400), 1, 60, 400 * time.Millisecond},
		"an export":                                {one("GET", "/api/products/", "", "lang=en", "", 500), 1, 60, 400 * time.Millisecond},
		"a crawler":                                {one("GET", "/articles/", "", "", "", 500), 1, 60, time.Second},
		"a link checker":                           {one("HEAD", "/articles/", "", "", "", 405), 1, 60, 300 * time.Millisecond},
		"a package manager":                        {one("GET", "/npm/", "", "", "", 500), 15, 12, 5 * time.Second},
		"an office":                                {one("GET", "/customers/", "", "", "", 500), 1, 80, 700 * time.Millisecond},
		"preflights":                               {one("OPTIONS", "/api/", "", "", "", 405), 6, 20, 3 * time.Second},
		"prices of all products on a page":         {one("GET", "/api/products/", "/price", "", "", 500), 24, 6, 10 * time.Second},
		"a page with ten parts, one after another": {one("GET", "/api/", "", "", "", 400), 10, 12, 5 * time.Second},
		"the apps of Nextcloud, every 30 seconds": {func(i int) []request {
			return []request{{"GET", "/ocs/v2.php/apps/" + name(i%30), "format=json", "", "", 500}}
		}, 30, 6, 30 * time.Second},
	} {
		e, n := bundled(t), 0
		for i := range c.times {
			for k := range c.atOnce {
				for j, r := range c.send(i*c.atOnce + k) {
					x := ev("203.0.113.9", time.Duration(i)*c.every+time.Duration(k)*8*time.Millisecond+time.Duration(j)*70*time.Millisecond, "/", 0)
					x.Method, x.ContentType, x.Took = r.method, r.contentType, 60*time.Millisecond
					x.SetText(r.path, r.query, []byte(r.body))
					x.SetStatus(r.status)
					n++
					if got := acted(run(e, x)); slices.Contains(got, "bindii/agentic-rapid-enumeration") {
						t.Errorf("%s: held after %d requests", what, n)
						e = bundled(t)
					}
				}
			}
		}
	}
}

// While an application is replaced, an office asks for dozens of pages that were
// there a moment ago, and once it is back, everybody may have to sign in again.
func TestRedeploymentIsNoScan(t *testing.T) {
	word := func(i int) string { return kitchen[i%24] + "-" + kitchen[(i*7+i/24)%24] }
	for name, c := range map[string]struct {
		status      int
		had, broken bool // see proxy.gonePages
		held        bool
	}{
		"nothing is there":            {404, true, true, false},
		"sessions are lost":           {401, true, false, false},
		"forbidden from now on":       {403, true, false, true},
		"pages that it never had":     {404, false, false, true},
		"pages behind a login":        {401, false, false, true},
		"the whole site is away":      {404, false, true, false},
		"pages for others, forbidden": {403, false, false, true},
	} {
		e, held := bundled(t), false
		for i := range 200 {
			x := ev("203.0.113.50", time.Duration(i)*300*time.Millisecond, "/shop/"+word(i), c.status)
			x.Had, x.Broken, x.Took = c.had, c.broken, 5*time.Millisecond
			x.Client.CorrelationKey = "browser-" + word(i%40)
			held = held || len(acted(run(e, x))) > 0
		}
		if held != c.held {
			t.Errorf("%s: held %t", name, held)
		}
	}
}
