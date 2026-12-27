package proxy

import (
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scenario"
)

// crowd plays requests through what decides on them, without a network and in a
// time of its own: what is broken, what a scenario sees, and the bundled ones.
type crowd struct {
	t      *testing.T
	broken brokenRequests
	engine *scenario.Engine
	start  time.Time
	held   map[string]bool
}

func newCrowd(t *testing.T) *crowd {
	t.Helper()
	c := &crowd{t: t, engine: scenario.NewEngine(scenario.EngineOptions{Budget: time.Second}), start: time.Now(), held: map[string]bool{}}
	cfg := testDefaults()
	rep := scenario.NewLoader(LoaderOptionsFromConfig(&cfg, slog.New(slog.DiscardHandler))).Load()
	if len(rep.Loaded) == 0 {
		t.Fatal("no scenarios")
	}
	c.engine.SetScenarios(rep.Loaded)
	return c
}

func (c *crowd) send(at time.Duration, ip, target, body string, status int) {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	a := netip.MustParseAddr(ip)
	rc := acquireContext()
	rc.Request, rc.Route, rc.ReceivedAt = r, "default", c.start.Add(at)
	rc.Client = identity.Client{IP: a, Prefix: identity.DefaultPrefix(a), CorrelationKey: "firefox", UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"}
	rc.bodyRead, rc.bodyPrefix, rc.maxBody, rc.FromApp = true, []byte(body), 64<<10, true
	ev := buildEvent(rc, func(*RequestContext) string { return "" }, func(identity.Client) bool { return false })
	rc.resp = ResponseMeta{Status: status, Type: "application/json", Duration: 60 * time.Millisecond, answered: 60 * time.Millisecond}
	rc.resp.Broken, rc.resp.Worked = c.broken.note(rc, status, rc.ReceivedAt)
	rc.completeEvent(ev)
	for _, m := range c.engine.Process(ev, 0) {
		if m.Action != "log" {
			c.held[m.Scenario] = true
		}
	}
	releaseContext(rc)
}

// Twenty visitors with the same browser open pages, each with seven queries at
// once. One of these has never worked, and after a while none does. None of that
// is an attack, but addresses that take turns with one are.
func TestCrowdOnABrokenPage(t *testing.T) {
	words := strings.Fields("kettle teapot saucer mug filter beans sugar spoon tray cup jug lid boil pour stir milk cream honey lemon ginger mint cocoa toast butter")
	for name, c := range map[string]struct {
		down   time.Duration // when the backend goes down
		attack bool
	}{
		"one part has never worked":   {time.Hour, false},
		"an outage after a while":     {200 * time.Second, false},
		"an outage early":             {40 * time.Second, false},
		"an attack from many address": {time.Hour, true},
	} {
		for seed := range 6 {
			r := rand.New(rand.NewPCG(uint64(seed), 7)) // #nosec G404 -- reproducible
			crowd := newCrowd(t)
			type visit struct {
				at      time.Duration
				visitor int
			}
			var visits []visit
			for v := range 20 {
				for at := time.Duration(r.IntN(20)) * time.Second; at < 10*time.Minute; at += time.Duration(15+r.IntN(20)) * time.Second {
					visits = append(visits, visit{at, v})
				}
			}
			slices.SortFunc(visits, func(a, b visit) int { return int(a.at - b.at) })
			for i, v := range visits {
				ip, page := fmt.Sprintf("198.51.%d.7", v.visitor), r.IntN(len(words))
				if c.attack {
					status := 500
					if i < 20 {
						status = 200 // each begins with a good one
					}
					crowd.send(v.at, ip, "/graphql", fmt.Sprintf(`{"q":"%s' union select %s from %s"}`, words[page], words[i%24], words[(i*7+i/24)%24]), status)
					continue
				}
				for n := range 7 {
					query, status := "recommendations { slug }", 500
					if n < 6 {
						query = words[(page*6+n)%24] + " { " + words[(page+n*5)%24] + " }"
						if v.at < c.down {
							status = 200
						}
					}
					crowd.send(v.at, ip, "/graphql", fmt.Sprintf(`{"query": "query { %s }", "page": "%s"}`, query, words[page]), status)
				}
			}
			if (len(crowd.held) > 0) != c.attack {
				t.Errorf("%s, seed %d: held by %v", name, seed, crowd.held)
			}
		}
	}
}
