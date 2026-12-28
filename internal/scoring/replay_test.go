package scoring

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// benignTrace generates a deterministic, sanitised sample of benign
// traffic: browsers loading pages and assets with think time, mobile apps
// polling, service-to-service API calls, many users behind shared NAT,
// crawlers walking a sitemap, and users hitting the odd 404 or 401.
func benignTrace(seed uint64, minutes int) []Event {
	rng := rand.New(rand.NewPCG(seed, seed^0xabcdef))
	type actor struct {
		c      identity.Client
		kind   string
		next   time.Time
		sess   string
		cursor int
	}
	var actors []*actor
	addr := func(i int) string { return fmt.Sprintf("198.%d.%d.%d", 18+i%2, (i/250)%250, 1+i%250) }
	for i := 0; i < 150; i++ { // browsers
		c := client(addr(i), fmt.Sprintf("browser-%d", i%6)) // few distinct browser fingerprints
		c.UserAgent = fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/14%d.0", i%3)
		c.CommonKey = true
		actors = append(actors, &actor{c: c, kind: "browser", sess: fmt.Sprintf("b%d", i)})
	}
	for i := 0; i < 40; i++ { // mobile polling
		c := client(addr(1000+i), fmt.Sprintf("okhttp-%d", i%2))
		c.UserAgent = "okhttp/4.12"
		actors = append(actors, &actor{c: c, kind: "mobile", sess: fmt.Sprintf("m%d", i)})
	}
	for i := 0; i < 5; i++ { // service-to-service
		c := client(fmt.Sprintf("10.1.0.%d", i+1), "svc")
		c.UserAgent = "Go-http-client/2.0"
		actors = append(actors, &actor{c: c, kind: "service", sess: fmt.Sprintf("svc%d", i)})
	}
	for i := 0; i < 60; i++ { // shared NAT: 60 users, 3 IPs
		c := client(fmt.Sprintf("100.64.0.%d", 1+i%3), fmt.Sprintf("browser-%d", i%6))
		c.UserAgent = fmt.Sprintf("Mozilla/5.0 (Macintosh) Safari/60%d", i%5)
		c.CommonKey = true
		actors = append(actors, &actor{c: c, kind: "browser", sess: fmt.Sprintf("n%d", i)})
	}
	for i := 0; i < 3; i++ { // crawlers
		c := client(fmt.Sprintf("66.249.66.%d", i+1), "crawler")
		c.UserAgent = "Mozilla/5.0 (compatible; Googlebot/2.1)"
		actors = append(actors, &actor{c: c, kind: "crawler"})
	}
	start := t0
	for _, a := range actors {
		a.next = start.Add(time.Duration(rng.IntN(60)) * time.Second)
	}
	end := start.Add(time.Duration(minutes) * time.Minute)
	pages := []string{"/", "/products", "/products/%d", "/category/shoes", "/cart", "/checkout", "/account", "/search", "/blog/getting-started", "/help"}
	var out []Event
	emit := func(a *actor, t time.Time, method, path, query, body string, status int) {
		ev := req(a.c, method, path, query, body, status)
		ev.Time = t
		ev.SessionKey = a.sess
		out = append(out, ev)
	}
	for {
		sort.Slice(actors, func(i, j int) bool { return actors[i].next.Before(actors[j].next) })
		a := actors[0]
		if !a.next.Before(end) {
			break
		}
		t := a.next
		switch a.kind {
		case "browser":
			p := pages[rng.IntN(len(pages))]
			if p == "/products/%d" {
				p = fmt.Sprintf(p, 100+rng.IntN(500))
			}
			q := ""
			if p == "/search" {
				q = "q=" + []string{"boots", "red+shoes", "sale", "gift card"}[rng.IntN(4)]
			}
			status := 200
			switch r := rng.IntN(100); {
			case r < 2:
				status = 404
			case r < 3:
				status = 401
			}
			emit(a, t, "GET", p, q, "", status)
			for k, asset := range []string{"/static/app.%d.js", "/static/site.%d.css", "/img/hero.webp", "/img/logo.svg"} {
				if k > 1 && rng.IntN(2) == 0 {
					continue
				}
				emit(a, t.Add(time.Duration(30+rng.IntN(300))*time.Millisecond), "GET", fmt.Sprintf(asset, 7), "", "", 200)
			}
			if p == "/checkout" && rng.IntN(3) == 0 { // form with a validation error, then a fix
				emit(a, t.Add(8*time.Second), "POST", "/checkout", "", `{"card":"4111","exp":"13/29"}`, 422)
				emit(a, t.Add(20*time.Second), "POST", "/checkout", "", `{"card":"4111","exp":"12/29"}`, 200)
			}
			a.next = t.Add(time.Duration(4+rng.IntN(40)) * time.Second)
		case "mobile":
			emit(a, t, "GET", "/api/v1/feed", fmt.Sprintf("since=%d", t.Unix()), "", 200)
			a.next = t.Add(time.Duration(25+rng.IntN(10)) * time.Second)
		case "service":
			emit(a, t, "POST", "/api/v1/events", "", fmt.Sprintf(`{"id":"%d","type":"order.created"}`, rng.Int64()), 202)
			a.next = t.Add(time.Duration(200+rng.IntN(600)) * time.Millisecond)
		case "crawler":
			a.cursor++
			emit(a, t, "GET", fmt.Sprintf("/products/%d", a.cursor), "", "", 200)
			a.next = t.Add(time.Duration(2+rng.IntN(4)) * time.Second)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

// TestBenignReplayBaseline replays benign traffic and requires at least
// 99.9% of requests to stay below the challenge threshold with default
// settings. The measured distribution is documented in docs/scoring.md.
func TestBenignReplayBaseline(t *testing.T) {
	modeltest.Simulation(t)
	if testing.Short() {
		t.Skip("replay")
	}
	s := newSim(t)
	trace := benignTrace(42, 20)
	threshold := DefaultSettings().Thresholds.Challenge
	var over int
	var scores []float64
	for i := range trace {
		ev := trace[i]
		r := s.e.Score(&ev)
		s.e.ObserveSync(ev)
		scores = append(scores, r.Score)
		if r.Score >= threshold {
			over++
			if over <= 3 {
				t.Logf("benign over threshold: %s %s %s score %.1f %+v", ev.Client.IP, ev.Method, ev.Path, r.Score, r.Reasons)
			}
		}
	}
	sort.Float64s(scores)
	p := func(q float64) float64 { return scores[int(float64(len(scores)-1)*q)] }
	t.Logf("benign requests %d: p50 %.1f p99 %.1f p99.9 %.1f max %.1f, over challenge %d (%.3f%%)",
		len(scores), p(0.5), p(0.99), p(0.999), scores[len(scores)-1], over, 100*float64(over)/float64(len(scores)))
	if frac := float64(over) / float64(len(trace)); frac > 0.001 {
		t.Fatalf("%.3f%% of benign requests at or above the challenge threshold", frac*100)
	}
}
