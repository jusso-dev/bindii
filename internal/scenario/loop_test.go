package scenario

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// Whoever goes through the same fourteen payloads again and again, not always in
// the same order, is held sooner or later. That one of them came after a similar
// one the first time does not help for good.
func TestAListOfPayloadsInAnyOrder(t *testing.T) {
	modeltest.Simulation(t)
	list := []string{`{"name": 123, "price": 5}`, `{"name": "", "price": 5}`, `{"price": 5}`, `{"name": "x", "price": "five"}`, `{"name": "x", "price": -1}`,
		`{"name": "x", "price": 5, "admin": true}`, `{"title": "x", "cost": 5}`, `{"name": ["x"], "price": 5}`, `{"name": "x", "price": 5.5}`, `{"name": "` + strings.Repeat("A", 80) + `", "price": 5}`,
		`{"name": "x", "price": 5, "tags": "one"}`, `{"name": "x" "price": 5}`, `[{"name": "x"}]`, `{"name": null, "price": 0}`}
	missed := 0
	for seed := range 100 {
		r := rand.New(rand.NewPCG(uint64(seed), 1)) // #nosec G404 G115 -- reproducible
		e, now, held := bundled(t), time.Duration(0), false
		for i := range 200 {
			x := ev("203.0.113.9", now, "/", 0)
			x.Method, x.ContentType, x.Client.CorrelationKey, x.Took = "POST", asJSON, "agent", 30*time.Millisecond
			x.SetText("/api/items", "", []byte(list[(i+r.IntN(3))%len(list)]))
			x.SetStatus(400)
			if held = held || len(acted(run(e, x))) > 0; held {
				break
			}
			now += time.Duration(800+r.IntN(800)) * time.Millisecond
		}
		if !held {
			missed++
		}
	}
	if missed > 3 {
		t.Errorf("%d of 100 were not held within 200 requests", missed)
	}
}
