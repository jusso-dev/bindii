package scenario

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
	"github.com/jusso-dev/bindii/scenarios"
)

// evt.Path is the escaped path, so one percent-encoded letter or a doubled
// slash hides a request from every path filter while the upstream still
// serves the file.
func TestEncodedPathsMatchSecretFileRecon(t *testing.T) {
	rep := NewLoader(LoaderOptions{Sources: []Source{{Origin: "bundled", FS: scenarios.Bundled}}}).Load()
	if len(rep.Errors) > 0 {
		t.Fatal(rep.Errors)
	}
	fires := func(target string) bool {
		e := engineWith(t, rep.Loaded...)
		r := httptest.NewRequest("GET", target, nil)
		x := ev("192.0.2.1", 0, "/", 200)
		x.SetText(scoring.RequestPath(r.URL), r.URL.RawQuery, nil)
		for _, m := range run(e, x) {
			if m.Scenario == "bindii/secret-file-recon" {
				return true
			}
		}
		return false
	}
	if !fires("/.env") {
		t.Fatal("control: plain /.env did not match")
	}
	for _, p := range []string{"/%2eenv", "/.%65nv", "//.env", "/x/../.env", "/%2egit/config", "/" + strings.Repeat("x/../", 200) + ".env", strings.Repeat("/", 2000) + ".env", "/" + strings.Repeat("a;b/../", 3000) + ".env"} {
		if !fires(p) {
			t.Errorf("%s does not match secret-file-recon", p)
		}
	}
}

const burstSequence = `
name: t/chain
type: sequence
version: 1
window: 10m
steps:
  - {name: recon, filter: "evt.Status == 404", count: 5, window: 60s}
  - {name: exploit, filter: "evt.Status == 500"}
decision: {action: block, duration: 1h, scope: ip}
`

// The step window is anchored at the step's first hit instead of sliding, so
// one early stray hit makes a full burst inside the window miss.
func TestStrayHitDoesNotHideBurst(t *testing.T) {
	attack := func(stray bool) int {
		e := engineWith(t, mustParse(t, burstSequence))
		n := 0
		if stray {
			n += len(run(e, ev("192.0.2.1", 0, "/typo", 404)))
		}
		for i := 0; i < 5; i++ { // five 404s in four seconds, spanning t=60s
			n += len(run(e, ev("192.0.2.1", time.Duration(58+i)*time.Second, "/x", 404)))
		}
		return n + len(run(e, ev("192.0.2.1", 70*time.Second, "/x", 500)))
	}
	if attack(false) != 1 {
		t.Fatal("control: the burst did not match")
	}
	if attack(true) != 1 {
		t.Fatal("the same burst is missed after one stray 404 58 seconds earlier")
	}
}

// Without a step window, partial progress on the first step never expires and
// pins the start of the sequence window.
func TestStaleFirstStepDoesNotPinWindow(t *testing.T) {
	s := mustParse(t, `
name: t/chain2
type: sequence
version: 1
window: 10m
steps:
  - {name: recon, filter: "evt.Status == 404", count: 3}
  - {name: exploit, filter: "evt.Status == 500"}
decision: {action: block, duration: 1h, scope: ip}
`)
	e := engineWith(t, s)
	run(e, ev("192.0.2.1", 0, "/typo", 404))
	at := 5 * time.Hour
	ms := run(e, ev("192.0.2.1", at, "/a", 404), ev("192.0.2.1", at+time.Second, "/b", 404), ev("192.0.2.1", at+2*time.Second, "/c", 404),
		ev("192.0.2.1", at+3*time.Second, "/x", 500))
	if len(ms) != 1 {
		t.Fatal("a complete chain within 4 seconds is missed because of one 404 five hours earlier")
	}
}

// A late event moves a distinct value's timestamp backwards.
func TestLateEventDoesNotRewindDistinctValue(t *testing.T) {
	s := mustParse(t, `
name: t/distinct
type: counter
version: 1
filter: "evt.Status == 404"
distinct: evt.Path
window: 60s
threshold: 3
decision: {action: block, duration: 1h, scope: ip}
`)
	e := engineWith(t, s)
	ms := run(e,
		ev("192.0.2.1", 100*time.Second, "/a", 404),
		ev("192.0.2.1", 45*time.Second, "/a", 404), // slow response, received earlier
		ev("192.0.2.1", 110*time.Second, "/b", 404),
		ev("192.0.2.1", 120*time.Second, "/c", 404))
	if len(ms) != 1 {
		t.Fatal("three distinct paths within 20 seconds missed: the late event rewound /a to t=45s")
	}
}

// A request that arrived long before the others but completes last must not
// stretch the window to take them all in.
func TestLateEventDoesNotStretchStepWindow(t *testing.T) {
	const y = "name: t/w\ntype: sequence\nversion: 1\nwindow: 1h\nsteps:\n  - {filter: 'evt.Status == 404', count: 4, window: 10s}\n  - {filter: 'evt.Status == 500'}\ndecision: {action: block}\n"
	for name, c := range map[string]struct {
		at   []int
		want int
	}{
		"never four in ten seconds": {[]int{100, 109, 118, 60, 127}, 0},
		"a real burst":              {[]int{100, 109, 118, 60, 127, 130, 131, 132}, 1},
		"a burst out of order":      {[]int{103, 101, 102, 100}, 1},
	} {
		e := engineWith(t, mustParse(t, y))
		for _, sec := range c.at {
			e.Process(ev("192.0.2.77", time.Duration(sec)*time.Second, "/x", 404), 0)
		}
		if ms := e.Process(ev("192.0.2.77", 140*time.Second, "/x", 500), 0); len(ms) != c.want {
			t.Errorf("%s: %d matches, want %d", name, len(ms), c.want)
		}
	}
}
