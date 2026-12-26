package scoring

import (
	"testing"
	"time"
)

func TestTries(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	const ms = time.Millisecond
	for name, c := range map[string]struct {
		at   []time.Duration // when new payloads came that were rejected
		took time.Duration
		want bool
	}{
		"one after another":                 {[]time.Duration{0, 400 * ms, 800 * ms, 1200 * ms, 1600 * ms}, 50 * ms, true},
		"three, too few":                    {[]time.Duration{0, 400 * ms, 800 * ms}, 50 * ms, false},
		"a page":                            {[]time.Duration{0, 3 * ms, 6 * ms, 9 * ms, 12 * ms, 15 * ms}, 80 * ms, false},
		"a page that is answered at once":   {[]time.Duration{0, 20 * ms, 40 * ms, 60 * ms, 80 * ms, 99 * ms}, ms, false},
		"four pages":                        {[]time.Duration{0, 3 * ms, 6 * ms, 5000 * ms, 5003 * ms, 5006 * ms, 9000 * ms, 9003 * ms, 9006 * ms, 12000 * ms, 12003 * ms, 12006 * ms}, 80 * ms, false},
		"a page after several":              {[]time.Duration{0, 400 * ms, 800 * ms, 1200 * ms, 1600 * ms, 3000 * ms, 3003 * ms, 3006 * ms, 3009 * ms}, 50 * ms, true},
		"one a minute":                      {[]time.Duration{0, time.Minute, 2 * time.Minute, 3 * time.Minute, 4 * time.Minute, 5 * time.Minute}, 50 * ms, false},
		"slow answers, but one after other": {[]time.Duration{0, 1100 * ms, 2200 * ms, 3300 * ms, 4400 * ms}, 5 * time.Second, true},
	} {
		var tr Tries
		now := start
		for _, at := range c.at {
			now = start.Add(at)
			tr.Note(&Event{Time: now, Took: c.took}, 7)
		}
		if got := tr.Several(now, 7); got != c.want {
			t.Errorf("%s: %t (%.2f)", name, got, tr.left(now))
		}
		if tr.Several(now, 8) {
			t.Errorf("%s: counts for another endpoint", name)
		}
		tr.Note(&Event{Time: now.Add(time.Second), Took: c.took}, 8)
		if tr.Several(now, 7) || tr.Several(now, 8) {
			t.Errorf("%s: an endpoint has what another had", name)
		}
	}
}
