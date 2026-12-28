package scoring

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// Busy applications send many requests, each with something new in it, and
// now and then one is refused. None of that may reach the threshold for a
// challenge, which a script or a page in the background cannot solve.
func TestBusyApplicationsAreNotChallenged(t *testing.T) {
	modeltest.Simulation(t)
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
		for _, agent := range []string{"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "ExampleSync/2.1"} {
			s := newSim(t)
			c := client("198.51.100.77", "busy")
			c.UserAgent = agent
			var peak Result
			for i := range 600 {
				rq := flow.f(i)
				ev := req(c, rq.method, rq.path, rq.query, rq.body, rq.status)
				ev.SessionKey, ev.AcceptsHTML = "session", false
				if res := s.step(ev, flow.gap/2+time.Duration(r.Int64N(int64(flow.gap)))); res.Score > peak.Score {
					peak = Result{Score: res.Score, Reasons: slices.Clone(res.Reasons)}
				}
			}
			if peak.Score >= DefaultSettings().Thresholds.Challenge {
				t.Errorf("%s (%s) scores %.1f: %+v", name, agent, peak.Score, peak.Reasons)
			}
		}
	}
}

// Someone who probes is told apart by how often they are refused, also when
// some of what they send is accepted.
func TestProbingScoresAmongAcceptedRequests(t *testing.T) {
	for _, accepted := range []int{0, 1} { // requests accepted for each that is not
		s := newSim(t)
		c := client("203.0.113.70", "agent")
		var peak float64
		for i := range 90 {
			status := 400
			if i%(accepted+1) != 0 {
				status = 200
			}
			ev := req(c, "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint("v", i), status)
			peak = max(peak, s.step(ev, 400*time.Millisecond).Score)
		}
		if peak < DefaultSettings().Thresholds.Challenge {
			t.Errorf("%d accepted for each refused: %.1f", accepted, peak)
		}
	}
}

// Visitors may have the fingerprint of an attacker, who may have chosen it.
func TestVisitorsWithTheFingerprintOfAnAttacker(t *testing.T) {
	th := DefaultSettings().Thresholds
	attack := func(s *sim, ip string) (last Result) {
		for i := range 40 {
			ev := req(client(ip, "same"), "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint("v", i), 400)
			ev.Decoy = i == 0
			last = s.step(ev, 300*time.Millisecond)
		}
		return last
	}
	visit := func(s *sim, ip, path string) Result {
		return s.step(req(client(ip, "same"), "GET", path, "", "", 200), 100*time.Millisecond)
	}
	s := newSim(t)
	if r := attack(s, "203.0.113.80"); r.Score < th.Tarpit {
		t.Errorf("the attacker scores %.1f", r.Score)
	}
	// Alone on the site with the attacker, a visitor can still pass a challenge.
	if r := visit(s, "198.51.100.1", "/"); r.Score >= th.Tarpit || !hasReason(r, "shared_fingerprint_safeguard") {
		t.Errorf("a visitor scores %.1f: %+v", r.Score, r.Reasons)
	}
	// An address of the attacker that does the same is not spared.
	bad := req(client("203.0.113.81", "same"), "POST", "/api/search", "", fuzzPayloads[0], 400)
	s.step(bad, 100*time.Millisecond)
	if r := s.step(bad, 100*time.Millisecond); r.Score < th.Tarpit {
		t.Errorf("another address of the attacker scores %.1f", r.Score)
	}

	// With more visitors it is plain that the fingerprint says nothing.
	s = newSim(t)
	for i := range 5 {
		visit(s, fmt.Sprintf("198.51.100.%d", 10+i), "/")
	}
	attack(s, "203.0.113.80")
	for i := range 5 {
		if r := visit(s, fmt.Sprintf("198.51.100.%d", 10+i), "/about"); r.Score >= th.Challenge {
			t.Errorf("visitor %d of several scores %.1f: %+v", i, r.Score, r.Reasons)
		}
	}
	if r := s.step(req(client("203.0.113.80", "same"), "GET", "/", "", "", 200), 100*time.Millisecond); r.Score < th.Challenge {
		t.Errorf("the attacker among visitors scores %.1f", r.Score)
	}
}

// Nothing that is added to the score of a fingerprint, for its network or
// its TLS stack, takes a visitor over the threshold for a tarpit either.
func TestFingerprintSafeguardIsFinal(t *testing.T) {
	const ja4 = "t13d1516h2_8daaf6152771_b0da82dd1658"
	for name, c := range map[string]struct {
		visitor string
		keys    []KeyKind
	}{
		"in the network of the attacker": {"203.0.113.7", DefaultSettings().Keys},
		"with its TLS stack":             {"198.51.100.7", []KeyKind{KeyIP, KeyJA4, KeyCorrelation, KeySession, KeyPrefix}},
	} {
		s := newSim(t)
		set := DefaultSettings()
		set.Keys = c.keys
		s.e.Apply(set)
		from := func(ip string) identity.Client {
			cl := client(ip, "same")
			cl.JA4 = ja4
			return cl
		}
		for i := range 60 {
			s.step(req(from("203.0.113.80"), "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint("v", i), 400), 300*time.Millisecond)
		}
		if r := s.step(req(from(c.visitor), "GET", "/", "", "", 200), 100*time.Millisecond); r.Score >= set.Thresholds.Tarpit || r.Score < set.Thresholds.Challenge {
			t.Errorf("a visitor %s scores %.1f: %+v", name, r.Score, r.Reasons)
		}
	}
	// An operator may weigh what an address does by itself without having
	// anything rejected, and that is not limited.
	s := newSim(t)
	set := DefaultSettings()
	set.Weights.Enumeration = 90
	s.e.Apply(set)
	var peak float64
	for i := range 200 {
		peak = max(peak, s.step(req(client("203.0.113.90", "copier"), "GET", fmt.Sprintf("/article/%c%c", 'a'+i/26, 'a'+i%26), "", "", 200), 100*time.Millisecond).Score)
	}
	if peak < set.Thresholds.Block {
		t.Errorf("a client that copies the site scores %.1f with a weight of 90 for that", peak)
	}
}

// An IPv6 host has a /64, and does not pass for many visitors with it: it scores
// as much as from one address.
func TestAddressesOfOneHostAreNoVisitors(t *testing.T) {
	probe := func(address func(part string, i int) string) (peak float64) {
		s := newSim(t)
		for i := range 60 {
			s.step(req(client(address("a", i), "agent"), "GET", "/", "", "", 200), 20*time.Millisecond)
		}
		for i := range 50 {
			ev := req(client(address("b", i), "agent"), "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint("v", i), 400)
			peak = max(peak, s.step(ev, 300*time.Millisecond).Score)
		}
		return peak
	}
	one := probe(func(string, int) string { return "2001:470:1:1::1" })
	many := probe(func(part string, i int) string { return fmt.Sprintf("2001:470:1:1::%s:%x", part, i+1) })
	if many < one-5 || one < 30 { // the number of payloads is an estimate
		t.Errorf("50 rejected probes score %.1f from one address, and %.1f from one /64", one, many)
	}
}

// The same without a fingerprint that stays: the browser is another each time.
func TestNewAddressAndBrowserEachTime(t *testing.T) {
	probe := func(address func(i int) string) (peak float64) {
		s := newSim(t)
		for i := range 50 {
			c := client(address(i), fmt.Sprint("agent-", i))
			c.UserAgent = "one" // more than a few make a shared address of it, which does not score as much
			ev := req(c, "POST", "/api/search", "", fuzzPayloads[i%len(fuzzPayloads)]+fmt.Sprint("v", i), 400)
			peak = max(peak, s.step(ev, 300*time.Millisecond).Score)
		}
		return peak
	}
	one := probe(func(int) string { return "2001:470:1:1::1" })
	many := probe(func(i int) string { return fmt.Sprintf("2001:470:1:1::%x", i+1) })
	if many != one || one < 40 {
		t.Errorf("50 rejected probes score %.1f from one address, and %.1f from one /64", one, many)
	}
	if home := probe(func(i int) string { return fmt.Sprintf("fd00:1:1:1::%x", i+1) }); home >= one {
		t.Errorf("50 people on an internal network score %.1f together", home)
	}
}

// A client alone in its network is no corroboration of itself. Another one that
// misbehaves there is.
func TestContextTakesSomeoneElse(t *testing.T) {
	probe := func(addresses ...string) Result {
		s := newSim(t)
		var r Result
		for i := range 60 {
			for n, a := range addresses {
				c := client(a, fmt.Sprint("agent-", n))
				r = s.step(req(c, "POST", "/api/search", "", fuzzPayloads[(i+n)%len(fuzzPayloads)]+fmt.Sprint("v", i), 400), 200*time.Millisecond)
			}
		}
		return r
	}
	if r := probe("203.0.113.5"); hasReason(r, "context") || r.Score < DefaultSettings().Thresholds.Challenge {
		t.Errorf("one: %+v", r)
	}
	if r := probe("203.0.113.5", "203.0.113.6"); !hasReason(r, "context") {
		t.Errorf("two: %+v", r)
	}
}

// Whoever copies files to a share asks for many names, and creates them.
func TestCopyingFilesIsNoEnumeration(t *testing.T) {
	copyFiles := func(created int) Result {
		s := newSim(t)
		var r Result
		for i := range 200 {
			p := "/files/" + letters(1000+i)
			r = s.step(req(client("198.51.100.7", "sync"), "HEAD", p, "", "", 404), 50*time.Millisecond)
			if i%created == 0 {
				r = s.step(req(client("198.51.100.7", "sync"), "PUT", p, "", "x", 201), 50*time.Millisecond)
			}
		}
		return r
	}
	if r := copyFiles(1); hasReason(r, "enumeration") {
		t.Errorf("a file for each name: %+v", r)
	}
	if r := copyFiles(20); !hasReason(r, "enumeration") || r.Score < 25 {
		t.Errorf("a file for every twentieth name: %+v", r)
	}
}

// See the test of the same name for the scenarios.
func TestDashboardWithoutItsSourceIsNotChallenged(t *testing.T) {
	modeltest.Simulation(t)
	for _, status := range []int{400, 403, 422, 500} {
		for _, every := range []time.Duration{time.Second, 5 * time.Second, 30 * time.Second} {
			for _, panels := range []int{1, 2, 4, 12, 40} {
				s := newSim(t)
				c := client("198.51.100.78", "browser")
				c.UserAgent = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
				var peak Result
				for i := range min(panels*60, 1200) {
					p := i % panels
					ev := req(c, "POST", "/api/ds/query", fmt.Sprintf("ds_type=prometheus&requestId=SQR%d", i),
						fmt.Sprintf(`{"queries":[{"refId":"A","datasource":{"type":"prometheus","uid":"prom"},"expr":"rate(kettle_%s_total[5m])","requestId":"%dA","intervalMs":15000}],"from":"%d","to":"%d"}`,
							[]string{"boiled", "filled", "emptied", "dropped"}[p%4]+strings.Repeat("_again", p/4), p+1, 1798272008626+i, 1798275608626+i), status)
					ev.SessionKey, ev.AcceptsHTML, ev.ContentType, ev.Took = "session", false, "application/json", 80*time.Millisecond
					gap := []time.Duration{1, 1, 14, 1, 2, 1, 30, 1, 1}[p%9] * time.Millisecond
					if p == 0 {
						gap = every
					}
					if res := s.step(ev, gap); res.Score > peak.Score {
						peak = Result{Score: res.Score, Reasons: slices.Clone(res.Reasons)}
					}
				}
				if peak.Score >= DefaultSettings().Thresholds.Challenge {
					t.Errorf("%d for %d panels every %s scores %.1f: %+v", status, panels, every, peak.Score, peak.Reasons)
				}
			}
		}
	}
}

// Opening a large application loads hundreds of scripts, and that is no search
// for anything. Someone who looks for files gets few of them.
func TestLoadingAnApplicationIsNoEnumeration(t *testing.T) {
	load := func(s *sim, c identity.Client, files, status int) (res Result) {
		for i := range files {
			ev := req(c, "GET", fmt.Sprintf("/assets/chunk-%s-%s.js", string(rune('a'+i%26)), strings.Repeat("x", 1+i/26)), "v=3", "", status)
			ev.Took = 30 * time.Millisecond
			res = s.step(ev, 5*time.Millisecond)
		}
		return res
	}
	points := func(res Result) (n float64) {
		for _, r := range res.Reasons {
			if r.Detector == DetEnumeration || r.Detector == DetPayloadMutation {
				n += r.Contribution
			}
		}
		return n
	}
	c := client("198.51.100.79", "browser")
	for _, status := range []int{200, 304} {
		if n := points(load(newSim(t), c, 200, status)); n > 0 {
			t.Errorf("200 scripts answered with %d score %.1f", status, n)
		}
	}
	if n := points(load(newSim(t), c, 200, 404)); n < 15 {
		t.Errorf("200 scripts that are not there score %.1f", n)
	}
	// The rest counts as before, whatever is loaded with it.
	s := newSim(t)
	load(s, c, 200, 200)
	var res Result
	for i := range 150 {
		res = s.step(req(c, "GET", fmt.Sprintf("/%s/%s", string(rune('a'+i%26)), strings.Repeat("y", 1+i/26)), "", "", 200), 50*time.Millisecond)
	}
	if n := points(res); n < 15 {
		t.Errorf("150 pages score %.1f", n)
	}
}

// A mistyped password, and what else went wrong before, has nothing to do with a
// dashboard whose source of data is down.
func TestErrorsElsewhereDoNotCountAgainstADashboard(t *testing.T) {
	s := newSim(t)
	c := client("198.51.100.80", "browser")
	for i, word := range []string{"kettle", "teapot", "saucer", "spoon", "sugar", "beans"} {
		s.step(req(c, "POST", []string{"/login", "/api/session", "/api/orders"}[i%3], "", `{"value":"`+word+`"}`, 400), 3*time.Second)
	}
	var peak Result
	for i := range 12 * 24 {
		p := i % 12
		ev := req(c, "POST", "/api/ds/query", fmt.Sprintf("requestId=SQR%d", i), `{"expr":"rate(`+strings.Repeat("kettle_", p+1)+`total[5m])"}`, 400)
		ev.Took = 80 * time.Millisecond
		gap := 3 * time.Millisecond
		if p == 0 {
			gap = 5 * time.Second
		}
		if res := s.step(ev, gap); res.Score > peak.Score {
			peak = Result{Score: res.Score, Reasons: slices.Clone(res.Reasons)}
		}
	}
	if peak.Score >= 10 {
		t.Errorf("scores %.1f: %+v", peak.Score, peak.Reasons)
	}
}

// Whoever edits a site opens a page every quarter of a minute, and each loads a
// hundred and fifty scripts within a second, from the cache or not. A program
// that asks for as many pages is as fast as before, whatever it loads between.
func TestWorkingInALargeApplicationScoresNothing(t *testing.T) {
	c := client("198.51.100.81", "browser")
	c.UserAgent = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
	script := func(i, status int) Event {
		ev := req(c, "GET", fmt.Sprintf("/js/%s-%s.js", string(rune('a'+i%26)), strings.Repeat("x", 1+i/26)), "", "", status)
		ev.Took, ev.AcceptsHTML = 20*time.Millisecond, false
		return ev
	}
	s := newSim(t)
	var peak Result
	step := func(ev Event, gap time.Duration) Result {
		res := s.step(ev, gap)
		if res.Score > peak.Score {
			peak = Result{Score: res.Score, Reasons: slices.Clone(res.Reasons)}
		}
		return res
	}
	for page := range 16 {
		step(req(c, "GET", "/admin/"+strings.Repeat("p", page%6+1), "", "", 200), 12*time.Second)
		for i := range 150 {
			step(script(i, []int{200, 304}[page%2]), time.Duration(i%7)*time.Millisecond)
		}
		for i := range 6 {
			ev := req(c, "GET", "/api/"+strings.Repeat("a", i+1), "", "", 200)
			ev.AcceptsHTML = false
			step(ev, 5*time.Millisecond)
		}
	}
	if peak.Score >= 5 {
		t.Errorf("an editor scores %.1f: %+v", peak.Score, peak.Reasons)
	}

	for _, between := range []int{0, 3} {
		s, peak = newSim(t), Result{}
		for i := range 300 {
			step(req(c, "GET", "/items/1", "", "", 200), 40*time.Millisecond)
			for j := range between {
				step(script(i*between+j, 200), time.Duration(1+i%13)*time.Millisecond)
			}
		}
		if !slices.ContainsFunc(peak.Reasons, func(r Reason) bool { return r.Detector == DetMachineCadence && r.Contribution > 6 }) {
			t.Errorf("a program that loads %d pictures between two requests scores %+v", between, peak.Reasons)
		}
	}
}
