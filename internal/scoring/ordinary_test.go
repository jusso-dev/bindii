package scoring

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// Busy applications send many requests, each with something new in it, and
// now and then one is refused. None of that may reach the threshold for a
// challenge, which a script or a page in the background cannot solve.
func TestBusyApplicationsAreNotChallenged(t *testing.T) {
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
