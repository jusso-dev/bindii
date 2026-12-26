package scoring

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// Whoever is held for what the application rejected goes on being held. The
// answers of Bindii are no sign that the application takes what is sent now.
func TestAnswersOfBindiiChangeNothing(t *testing.T) {
	for name, paced := range map[string]time.Duration{"fast": 20 * time.Millisecond, "one a second": time.Second} {
		e := NewEngine(DefaultSettings(), Options{})
		start, limit := time.Now(), DefaultSettings().Thresholds.Challenge
		held, through, first, most := 0, 0, 0.0, 0.0
		for i := range 300 {
			ev := &Event{Time: start.Add(time.Duration(i) * paced), Method: "POST", ContentType: "application/json", Took: 5 * time.Millisecond}
			ev.Client.IP, ev.Client.CorrelationKey = netip.MustParseAddr("203.0.113.9"), "agent"
			tricks := []string{`' or 1=1--`, `%2527%2520or`, `1/**/union/**/select`, `SeLeCt * FrOm x`, `..;/admin`}
			ev.SetText("/api/search", "", fmt.Appendf(nil, `{"q":"%s","n":"%c%c%c"}`, tricks[i%len(tricks)], 'a'+i%26, 'a'+i/26, 'a'+i%7))
			status := 400
			if score := e.Score(ev).Score; score >= limit {
				if held++; held == 1 {
					first = score
				}
				most = max(most, score)
				ev.ByBindii, status = true, 403
			} else if held > 0 {
				through++
			}
			ev.SetStatus(status)
			e.ObserveSync(*ev)
		}
		// What was seen is forgotten after a minute, and then it takes a few
		// requests to see it again.
		if minutes := int(time.Duration(300)*paced/time.Minute) + 1; held < 150 || through > 12*(minutes-1) {
			t.Errorf("%s: %d of 300 requests held, and %d got through after the first of them", name, held, through)
		}
		// Nor does it get worse, apart from the rate.
		if most > first+15 {
			t.Errorf("%s: held at %.0f points first, and at %.0f later", name, first, most)
		}
		_ = e.Close(t.Context())
	}
}
