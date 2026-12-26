package scenario

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
	"github.com/jusso-dev/bindii/scenarios"
)

// bundled returns an engine with the scenarios that Bindii comes with.
func bundled(t *testing.T) *Engine {
	t.Helper()
	rep := NewLoader(LoaderOptions{Sources: []Source{{Origin: "bundled", FS: scenarios.Bundled}}}).Load()
	if len(rep.Errors) > 0 || len(rep.Loaded) == 0 {
		t.Fatalf("bundled scenarios: %d, %v", len(rep.Loaded), rep.Errors)
	}
	return engineWith(t, rep.Loaded...)
}

// acted returns the scenarios that matched and do more than log.
func acted(ms []Match) (names []string) {
	for _, m := range ms {
		if m.Action != "log" {
			names = append(names, m.Scenario)
		}
	}
	return names
}

// Busy applications send many requests, each with something new in it, and
// now and then one is refused. See the test of the same name in scoring.
func TestBusyApplicationsMatchNothing(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- reproducible
	words := strings.Fields("kettle teapot saucer mug filter beans sugar spoon tray cup jug lid blue red large small")
	text := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(words[r.IntN(len(words))] + " ")
		}
		return b.String()
	}
	type request struct {
		method, path, query, body string
		status                    int
	}
	every := func(i, n, status, otherwise int) int {
		if i%n == n-1 {
			return status
		}
		return otherwise
	}
	flows := map[string]struct {
		gap time.Duration
		f   func(i int) request
	}{
		"autosave":         {2 * time.Second, func(i int) request { return request{"PUT", "/api/drafts/12", "", text(i%60 + 5), 200} }},
		"telemetry":        {200 * time.Millisecond, func(int) request { return request{"POST", "/collect", "", text(4), 204} }},
		"upload in chunks": {150 * time.Millisecond, func(int) request { return request{"PATCH", "/uploads/8f3a", "", text(40), 204} }},
		"saving every row of a table": {120 * time.Millisecond, func(i int) request {
			return request{"PUT", fmt.Sprintf("/api/items/%d", 1000+i), "", text(4), every(i, 40, 422, 200)}
		}},
		"deleting every row": {120 * time.Millisecond, func(i int) request { return request{"DELETE", fmt.Sprintf("/api/items/%d", 1000+i), "", "", 204} }},
		"import":             {120 * time.Millisecond, func(i int) request { return request{"POST", "/api/items", "", text(4), every(i, 25, 409, 201)} }},
		"photographs":        {time.Second, func(i int) request { return request{"GET", fmt.Sprintf("/api/photos/%d", 1000+i), "", "", 200} }},
		"map": {60 * time.Millisecond, func(i int) request {
			return request{"GET", fmt.Sprintf("/tiles/12/%d/%d.pbf", 3700+i%9, 2400+i/9), "", "", 200}
		}},
		"film": {2 * time.Second, func(i int) request { return request{"GET", fmt.Sprintf("/film/seg-%05d.m4s", i), "", "", 206} }},
		"one endpoint for everything": {400 * time.Millisecond, func(i int) request {
			return request{"POST", "/graphql", "", text(5), every(i, 15, 400, 200)}
		}},
		"search with filters": {time.Second, func(i int) request {
			return request{"GET", "/search", fmt.Sprintf("q=%s&page=%d&f%d=1", words[i%16], i%5, i%15), "", 200}
		}},
		"game": {300 * time.Millisecond, func(i int) request { return request{"POST", "/api/games/7/moves", "", text(2), every(i, 12, 409, 200)} }},
		"spreadsheet used by many": {400 * time.Millisecond, func(i int) request {
			return request{"PATCH", "/api/sheets/3/cells", "", text(3), every(i, 12, 409, 200)}
		}},
	}
	for name, flow := range flows {
		e := bundled(t)
		at := time.Unix(1_800_000_000, 0)
		for i := range 600 {
			rq := flow.f(i)
			x := scoring.Event{Time: at, Method: rq.method, Status: rq.status, ContentType: "application/json"}
			x.SetText(rq.path, rq.query, []byte(rq.body))
			x.Client.IP, x.Client.CorrelationKey = ev("198.51.100.77", 0, "/", 0).Client.IP, "busy"
			if got := acted(e.Process(&x, 0)); len(got) > 0 {
				t.Errorf("%s: %v after %d requests, %s", name, got, i+1, at.Sub(time.Unix(1_800_000_000, 0)).Round(time.Second))
				break
			}
			at = at.Add(flow.gap/2 + time.Duration(r.Int64N(int64(flow.gap))))
		}
	}
}

// Someone who probes one endpoint is caught within a few requests, also when
// every other one is accepted.
func TestProbingMatchesAmongAcceptedRequests(t *testing.T) {
	payloads := strings.Fields("%27+OR+1=1-- 1/**/UNION SeLeCt+x ../../etc ..;/admin <script> &#x3c;svg {{7*7}} ${jndi} admin'-- [] null -1 1e99 true")
	for _, accepted := range []int{0, 1} {
		e := bundled(t)
		var got []string
		n := 0
		for i := 0; i < 60 && len(got) == 0; i++ {
			x := ev("203.0.113.70", time.Duration(i)*700*time.Millisecond, "/", 400)
			if i%(accepted+1) != 0 {
				x.Status = 200
			}
			x.Method, x.ContentType, x.Client.CorrelationKey = "POST", "application/json", "agent"
			x.SetText("/api/search", "", []byte(`{"q":"`+payloads[i%len(payloads)]+fmt.Sprintf(` %c"}`, 'a'+i%26)))
			got, n = acted(e.Process(x, 0)), i+1
		}
		t.Logf("%d accepted for each refused: %v after %d requests", accepted, got, n)
		if limit := 15 * (accepted + 1); len(got) == 0 || n > limit {
			t.Errorf("%d accepted for each refused: %v after %d requests, want a match within %d", accepted, got, n, limit)
		}
	}
}

// Someone who guesses passwords gets a 401 each time, like a page whose
// session has expired. What tells them apart is that a password was sent,
// whatever the page to sign in is called.
func TestPasswordGuessingMatches(t *testing.T) {
	words := strings.Fields("password letmein qwerty dragon monkey sunshine princess football shadow master welcome batman trustno iloveyou")
	word := func(i int) string { return words[i%14] + words[(i*5+i/14)%14] }
	for name, c := range map[string]struct {
		request func(x *scoring.Event, i int)
		want    bool
	}{
		"form to log in": {func(x *scoring.Event, i int) { x.SetText("/api/login", "", []byte(`{"u":"admin","p":"`+word(i)+`"}`)) }, true},
		"another name": {func(x *scoring.Event, i int) {
			x.SetText("/konto/zugang", "", []byte(`{"name":"admin","kennwort":"`+word(i)+`"}`))
		}, true},
		"password in a form": {func(x *scoring.Event, i int) { x.SetText("/account/enter", "", []byte("user=admin&Password="+word(i))) }, true},
		"codes":              {func(x *scoring.Event, i int) { x.SetText("/check", "", []byte(fmt.Sprintf(`{"otp":"%s"}`, word(i)))) }, true},
		"basic authentication": {func(x *scoring.Event, i int) {
			x.SetBasicAuth("admin", word(i))
			x.SetText("/manager/html", "", nil)
		}, true},
		"the same basic credentials": {func(x *scoring.Event, _ int) {
			x.SetBasicAuth("backup", "expired")
			x.SetText("/dav/calendar", "", nil)
		}, false},
		"form to log in behind basic authentication": {func(x *scoring.Event, i int) {
			x.SetBasicAuth("x", "x")
			x.SetText("/api/login", "", []byte(`{"user":"admin","secret":"`+word(i)+`"}`))
		}, true},
		"new data with the same basic credentials": {func(x *scoring.Event, i int) {
			x.SetBasicAuth("shipper", "expired")
			x.SetText(fmt.Sprintf("/push/%c", 'a'+i%26), "", []byte(`{"line":"`+word(i)+" "+word(i*3+1)+`"}`))
		}, false},
		"notes that can be pinned": {func(x *scoring.Event, i int) {
			x.SetText("/api/notes/12", "", []byte(`{"pinned":false,"text":"`+word(i)+" "+word(i*3+1)+`"}`))
		}, false},
		"notes about a password": {func(x *scoring.Event, i int) {
			x.SetText("/api/notes/12", "", []byte(`{"text":"ask for the wifi password `+word(i)+" "+word(i*3+1)+`"}`))
		}, false},
		"a page without a session": {func(x *scoring.Event, i int) {
			x.SetText("/graphql", "", []byte(fmt.Sprintf(`{"query":"{ part%c%c { id name } }"}`, 'a'+i%26, 'a'+i/26)))
		}, false},
	} {
		for _, addresses := range []int{1, 20} {
			e, matched := bundled(t), 0
			for i := range 100 {
				x := ev(fmt.Sprintf("203.0.%d.4", i%addresses), time.Duration(i)*400*time.Millisecond, "/", 401)
				x.Method, x.ContentType, x.Client.CorrelationKey = "POST", "application/json", "agent"
				c.request(x, i)
				matched += len(acted(e.Process(x, 0)))
			}
			if (matched > 0) != c.want {
				t.Errorf("%s from %d addresses: %d matches, want any: %t", name, addresses, matched, c.want)
			}
		}
	}
}
