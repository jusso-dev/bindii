package scoring

import (
	"math"
	"time"
)

// Tries tells whether a client tries out one thing after another. A page that
// is refused what it asks for repeats it, with every refresh of a dashboard for
// example, and that is no reaction to the answers. But whoever goes through a
// list of payloads may start again from the top.
//
// So repetitions count for clients that have sent several new payloads in a row
// that were rejected, to one endpoint. What came together with another does not
// add to that, because pages send all they need at once.
type Tries struct {
	n     float64 // new payloads that came alone, halved every minute
	to    uint64  // a hash of the endpoint
	at    int64   // when the latest of them came
	took  time.Duration
	alone bool // nothing came together with that one so far
}

const (
	// severalTries is how many it takes.
	severalTries = 4
	// samePage is how close to each other requests of a page come even if the
	// first has been answered.
	samePage = 100 * time.Millisecond
)

// Note records a new payload that an endpoint rejected.
func (t *Tries) Note(ev *Event, endpoint uint64) {
	if t.to != endpoint {
		*t = Tries{to: endpoint}
	}
	at := time.Unix(0, t.at)
	if t.at != 0 && (ev.Together(at, t.took, atOnce) || ev.Time.Sub(at).Abs() < samePage) {
		if t.alone {
			t.alone, t.n = false, max(0, t.n-1)
		}
		return
	}
	t.n = t.left(ev.Time) + 1
	t.at, t.took, t.alone = max(t.at, ev.Time.UnixNano()), ev.Took, true
}

// Several reports whether an endpoint has had enough lately.
func (t *Tries) Several(now time.Time, endpoint uint64) bool {
	return t.to == endpoint && t.left(now) >= severalTries
}

func (t *Tries) left(now time.Time) float64 {
	return t.n * math.Exp2(-max(0, float64(now.UnixNano()-t.at))/float64(time.Minute))
}
