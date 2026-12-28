package scenario

import (
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
	"github.com/jusso-dev/bindii/scenarios"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

var t0 = time.Unix(1_800_000_000, 0)

func mustParse(t *testing.T, y string) *Scenario {
	t.Helper()
	list, errs := ParseFile("test.yaml", []byte(y))
	if len(errs) > 0 || len(list) != 1 {
		t.Fatalf("parse: %v", errs)
	}
	return list[0]
}

func ev(ip string, at time.Duration, path string, status int) *scoring.Event {
	a := netip.MustParseAddr(ip)
	np, _ := scoring.NormalisePath(path)
	return &scoring.Event{Time: t0.Add(at), Client: identity.Client{IP: a, CorrelationKey: "k-" + ip, Prefix: identity.DefaultPrefix(a)},
		Method: "GET", Path: np, RawPath: path, Status: status, PayloadSig: scoring.PayloadSignature(np, "", nil)}
}

func run(e *Engine, evs ...*scoring.Event) []Match {
	var out []Match
	for _, x := range evs {
		out = append(out, e.Process(x, 0)...)
	}
	return out
}

func engineWith(t *testing.T, ss ...*Scenario) *Engine {
	t.Helper()
	e := NewEngine(EngineOptions{Budget: time.Second})
	e.SetScenarios(ss)
	return e
}

func TestTrigger(t *testing.T) {
	s := mustParse(t, `
name: t/decoy
type: trigger
version: 1
filter: "evt.Decoy"
decision: {action: tarpit, duration: 24h, scope: ip}
reentry_guard: 1h
`)
	e := engineWith(t, s)
	a := ev("192.0.2.1", 0, "/.env", 200)
	a.Decoy = true
	b := ev("192.0.2.1", time.Minute, "/.env", 200)
	b.Decoy = true
	c := ev("192.0.2.1", 2*time.Hour, "/.env", 200)
	c.Decoy = true
	ms := run(e, ev("192.0.2.1", 0, "/", 200), a, b, c)
	if len(ms) != 2 {
		t.Fatalf("matches %d (reentry guard should suppress the second)", len(ms))
	}
	if ms[0].Action != "tarpit" || ms[0].Key.Kind != scoring.KeyIP || ms[0].Key.Val != "192.0.2.1" || ms[0].Duration != 24*time.Hour {
		t.Fatalf("%+v", ms[0])
	}
}

func TestLeakyTiming(t *testing.T) {
	s := mustParse(t, `
name: t/leaky
type: leaky
version: 1
filter: "evt.Status >= 400"
capacity: 3
leak: 10s
decision: {action: block, duration: 1h}
`)
	e := engineWith(t, s)
	// 4 errors one second apart overflow capacity 3.
	var ms []Match
	for i := 0; i < 4; i++ {
		ms = append(ms, e.Process(ev("192.0.2.2", time.Duration(i)*time.Second, "/x", 403), 0)...)
	}
	if len(ms) != 1 {
		t.Fatalf("fast errors: %d matches", len(ms))
	}
	// Slow errors: one every 11 s leaks faster than it fills.
	e2 := engineWith(t, s)
	ms = nil
	for i := 0; i < 20; i++ {
		ms = append(ms, e2.Process(ev("192.0.2.3", time.Duration(i)*11*time.Second, "/x", 403), 0)...)
	}
	if len(ms) != 0 {
		t.Fatalf("slow errors fired %d times", len(ms))
	}
}

func TestLeakyDistinct(t *testing.T) {
	s := mustParse(t, `
name: t/distinct
type: leaky
version: 1
filter: "evt.Status >= 400"
distinct: evt.Path
capacity: 3
leak: 1m
min_distinct: 4
decision: {action: tarpit, duration: 10m}
`)
	e := engineWith(t, s)
	// Repeats of one path do not fill the bucket.
	for i := 0; i < 20; i++ {
		if ms := e.Process(ev("192.0.2.4", time.Duration(i)*time.Second, "/same", 400), 0); len(ms) != 0 {
			t.Fatal("repeated path fired")
		}
	}
	var ms []Match
	for i := 0; i < 5; i++ {
		ms = append(ms, e.Process(ev("192.0.2.4", time.Minute+time.Duration(i)*time.Second, fmt.Sprintf("/p%d", i), 400), 0)...)
	}
	if len(ms) != 1 {
		t.Fatalf("distinct paths: %d matches", len(ms))
	}
}

func TestCounterWindow(t *testing.T) {
	s := mustParse(t, `
name: t/counter
type: counter
version: 1
filter: "evt.Status == 404"
window: 1m
threshold: 5
decision: {action: challenge, duration: 15m}
`)
	e := engineWith(t, s)
	var ms []Match
	for i := 0; i < 5; i++ { // 5 within the window
		ms = append(ms, e.Process(ev("192.0.2.5", time.Duration(i)*10*time.Second, "/m", 404), 0)...)
	}
	if len(ms) != 1 {
		t.Fatalf("in window: %d", len(ms))
	}
	e2 := engineWith(t, s)
	ms = nil
	for i := 0; i < 10; i++ { // one every 20 s: at most 3 in any minute
		ms = append(ms, e2.Process(ev("192.0.2.6", time.Duration(i)*20*time.Second, "/m", 404), 0)...)
	}
	if len(ms) != 0 {
		t.Fatalf("spread out fired %d", len(ms))
	}
}

func TestSequence(t *testing.T) {
	s := mustParse(t, `
name: t/chain
type: sequence
version: 1
groupby: evt.Client.IP
window: 10m
steps:
  - name: recon
    filter: "evt.Status == 404"
    count: 3
  - name: probe
    filter: 'evt.Path matches "^/(actuator|\\.git|\\.env)"'
    max_gap: 2m
  - name: exploit
    filter: "evt.Status in [400, 403, 500]"
    count: 2
    max_gap: 2m
decision: {action: block, duration: 1h, scope: ip}
`)
	e := engineWith(t, s)
	ip := "192.0.2.7"
	ms := run(e,
		ev(ip, 0, "/a", 404), ev(ip, time.Second, "/b", 404), ev(ip, 2*time.Second, "/c", 404),
		ev(ip, 30*time.Second, "/actuator/env", 403),
		ev(ip, 40*time.Second, "/api", 400), ev(ip, 41*time.Second, "/api", 500),
	)
	if len(ms) != 1 || ms[0].Action != "block" {
		t.Fatalf("chain: %+v", ms)
	}
	// Gap too long between recon and probe: no match.
	e2 := engineWith(t, s)
	ms = run(e2,
		ev(ip, 0, "/a", 404), ev(ip, time.Second, "/b", 404), ev(ip, 2*time.Second, "/c", 404),
		ev(ip, 5*time.Minute, "/actuator/env", 403),
		ev(ip, 5*time.Minute+time.Second, "/api", 400), ev(ip, 5*time.Minute+2*time.Second, "/api", 500),
	)
	if len(ms) != 0 {
		t.Fatalf("gap exceeded but matched: %+v", ms)
	}
	// Out of order steps do not match.
	e3 := engineWith(t, s)
	if ms := run(e3, ev(ip, 0, "/actuator", 403), ev(ip, time.Second, "/api", 400), ev(ip, 2*time.Second, "/api", 500)); len(ms) != 0 {
		t.Fatal("out of order matched")
	}
}

func TestPayloadChangedHelper(t *testing.T) {
	s := mustParse(t, `
name: t/changed
type: counter
version: 1
filter: "evt.PayloadChanged && evt.Status >= 400"
window: 1m
threshold: 3
decision: {action: log}
`)
	e := engineWith(t, s)
	mk := func(i int, body string) *scoring.Event {
		x := ev("192.0.2.8", time.Duration(i)*time.Second, "/api", 400)
		x.PayloadSig = scoring.PayloadSignature("/api", "", []byte(body))
		return x
	}
	same := run(e, mk(0, `{"a":1}`), mk(1, `{"a":1}`), mk(2, `{"a":1}`), mk(3, `{"a":1}`))
	if len(same) != 0 {
		t.Fatal("unchanged payloads counted")
	}
	diff := run(e, mk(4, `{"q":"' OR 1=1"}`), mk(5, `{"x":"<script>"}`), mk(6, `{"cmd":"id;uname -a"}`), mk(7, `{"path":"../../etc/passwd"}`))
	if len(diff) != 1 {
		t.Fatalf("changed payloads: %d", len(diff))
	}
}

// Scenarios share one evaluation input per event, but PayloadChanged
// depends on the groupby field: on one event it can hold for a scenario
// grouped by IP and not for one grouped by correlation key, whichever is
// evaluated first.
func TestPayloadChangedIsPerGroupField(t *testing.T) {
	y := "name: t/%s\ntype: trigger\nversion: 1\nfilter: 'evt.PayloadChanged'\ngroupby: %s\ndecision: {action: log}\n"
	e := engineWith(t,
		mustParse(t, fmt.Sprintf(y, "corr", "evt.Client.CorrelationKey")),
		mustParse(t, fmt.Sprintf(y, "ip", "evt.Client.IP")),
	)
	bodies := []string{`{"a":1}`, `{"q":"' OR 1=1"}`}
	for i := 0; i < 8; i++ { // the starting scenario rotates per event
		x := ev("192.0.2.9", time.Duration(i)*time.Second, "/api", 200)
		x.PayloadSig = scoring.PayloadSignature("/api", "", []byte(bodies[i%2]))
		x.Client.CorrelationKey = fmt.Sprintf("new-%d", i) // first seen: never changed
		var got []string
		for _, m := range e.Process(x, 0) {
			got = append(got, m.Scenario)
		}
		want := "[t/ip]"
		if i == 0 {
			want = "[]"
		}
		if fmt.Sprint(got) != want {
			t.Fatalf("event %d matched %v, want %s", i, got, want)
		}
	}
}

// The event must not be copied once per scenario: with 50 scenarios that
// was over 40 KB of garbage per request.
func TestProcessAllocationIndependentOfScenarioCount(t *testing.T) {
	var ss []*Scenario
	for i := 0; i < 50; i++ {
		ss = append(ss, mustParse(t, fmt.Sprintf("name: t/s%d\ntype: trigger\nversion: 1\nfilter: 'evt.Status == 500'\ndecision: {action: log}\n", i)))
	}
	e := engineWith(t, ss...)
	x := ev("192.0.2.10", 0, "/", 200)
	const n = 500
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < n; i++ {
		e.Process(x, 0)
	}
	runtime.ReadMemStats(&after)
	// About 2 KB (more under -race, which empties sync.Pools at random);
	// one copy of the event per scenario alone is over 20 KB.
	if per := (after.TotalAlloc - before.TotalAlloc) / n; per > 12<<10 {
		t.Fatalf("%d bytes allocated per event with 50 scenarios", per)
	}
}

func TestHelpers(t *testing.T) {
	cases := map[string]bool{
		`lower(evt.Method) == "get"`:              true,
		`contains(evt.RawPath, "env")`:            true,
		`hasPrefix(evt.Path, "/.e")`:              true,
		`entropy("aaaa") == 0`:                    true,
		`entropy(evt.RawPath) > 1`:                true,
		`encodingDepth("%2527") == 2`:             true,
		`hasEncoding("percent,double", "double")`: true,
		`evt.Status in [200, 404]`:                true,
		`len(evt.Path) > 100`:                     false,
	}
	for src, want := range cases {
		f, err := CompileFilter(src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		e := FromEvent(ev("192.0.2.9", 0, "/.env", 404), 0)
		if got, err := f.Match(&e); err != nil || got != want {
			t.Errorf("%s = %v (%v), want %v", src, got, err, want)
		}
	}
}

func TestFilterValidation(t *testing.T) {
	bad := map[string]string{
		`evt.Nope == 1`:                "no field",
		`evt.Status == "x"`:            "mismatched",
		`evt.Path matches evt.RawPath`: "constant string pattern",
		`evt.Path matches "(a)\\1"`:    "regexp", // backreferences are not RE2
		`evt.Path matches "` + strings.Repeat("a", MaxRegexLen+1) + `"`: "longer than",
		`os.Exit(1)`: "unknown name",
		`evt.Status`: "bool",
		strings.Repeat("evt.Status == 1 || ", 200) + "true": "",
	}
	for src, want := range bad {
		_, err := CompileFilter(src)
		if err == nil {
			t.Errorf("accepted %q", src)
			continue
		}
		if want != "" && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %q does not mention %q", src, err, want)
		}
	}
}

func TestScenarioValidationErrors(t *testing.T) {
	y := `
name: Bad Name
type: leaky
version: 0
filter: "evt.Status >= "
capacity: 0
leak: 1ms
wat: true
decision: {action: nuke, scope: everywhere}
`
	_, errs := ParseFile("bad.yaml", []byte(y))
	if len(errs) == 0 {
		t.Fatal("no errors")
	}
	if !strings.Contains(errs.Error(), "bad.yaml") || !strings.Contains(errs.Error(), "wat") {
		t.Fatalf("unknown field not reported with file: %v", errs)
	}
	y2 := strings.Replace(y, "wat: true\n", "", 1)
	_, errs = ParseFile("bad.yaml", []byte(y2))
	for _, want := range []string{"name", "version", "filter", "capacity", "leak", "decision.action", "decision.scope"} {
		found := false
		for _, e := range errs {
			if e.Field == want && e.Line > 0 {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s (with line) in %v", want, errs)
		}
	}
	if _, errs := ParseFile("x.yaml", []byte("name: [unclosed\n")); len(errs) == 0 {
		t.Fatal("malformed YAML accepted")
	}
	if _, errs := ParseFile("x.yaml", make([]byte, MaxFileBytes+1)); len(errs) == 0 {
		t.Fatal("oversized file accepted")
	}
	big := strings.Replace(y2, "capacity: 0", "capacity: 99999999", 1)
	if _, errs := ParseFile("x.yaml", []byte(big)); !strings.Contains(errs.Error(), "capacity") {
		t.Fatal("oversized capacity accepted")
	}
}

func TestBundledRulesetValid(t *testing.T) {
	n := 0
	err := fs.WalkDir(scenarios.Bundled, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, _ := fs.ReadFile(scenarios.Bundled, p)
		list, errs := ParseFile(p, data)
		if len(errs) > 0 {
			t.Errorf("%v", errs)
		}
		n += len(list)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("starter ruleset has %d scenarios", n)
	}
}

func writeScen(t *testing.T, dir, file, name string, version int, action string) {
	t.Helper()
	y := fmt.Sprintf("name: %s\ntype: trigger\nversion: %d\nfilter: \"evt.Decoy\"\ndecision: {action: %s, duration: 1h}\n", name, version, action)
	if err := os.WriteFile(filepath.Join(dir, file), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
}

func byName(list []*Scenario, n string) *Scenario {
	for _, s := range list {
		if s.Name == n {
			return s
		}
	}
	return nil
}

func TestLoaderPrecedenceOverridesAndDisable(t *testing.T) {
	bundled, local, feed := t.TempDir(), t.TempDir(), t.TempDir()
	writeScen(t, bundled, "a.yaml", "x/a", 1, "log")
	writeScen(t, feed, "a.yaml", "x/a", 2, "block") // newer version from a feed
	writeScen(t, local, "b.yaml", "x/b", 1, "log")
	writeScen(t, feed, "b.yaml", "x/b", 9, "block") // feed must not replace local
	writeScen(t, bundled, "c.yaml", "x/c", 1, "challenge")
	writeScen(t, bundled, "d.yaml", "x/d", 1, "tarpit")
	l := NewLoader(LoaderOptions{
		Sources:       []Source{{Dir: bundled, Origin: "bundled"}, {Dir: local, Origin: "local"}, {Dir: feed, Origin: "feed"}},
		Disabled:      []string{"x/c"},
		Overrides:     map[string]Override{"x/d": {Decision: &DecisionDef{Action: "log"}}},
		MaxFeedAction: "tarpit",
	})
	rep := l.Load()
	if len(rep.Errors) > 0 {
		t.Fatal(rep.Errors)
	}
	if a := byName(rep.Loaded, "x/a"); a.Version != 2 || a.Origin != "feed" || a.Action() != "tarpit" {
		t.Fatalf("x/a: v%d %s %s (feed action must be capped at tarpit)", a.Version, a.Origin, a.Action())
	}
	if b := byName(rep.Loaded, "x/b"); b.Origin != "local" || b.Action() != "log" {
		t.Fatalf("x/b replaced by feed: %s %s", b.Origin, b.Action())
	}
	if !byName(rep.Loaded, "x/c").Disabled {
		t.Fatal("x/c not disabled")
	}
	if d := byName(rep.Loaded, "x/d"); d.Action() != "log" {
		t.Fatalf("override not applied: %s", d.Action())
	}
}

func TestLoaderKeepsLastGood(t *testing.T) {
	dir := t.TempDir()
	writeScen(t, dir, "a.yaml", "x/a", 1, "tarpit")
	writeScen(t, dir, "b.yaml", "x/b", 1, "log")
	l := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: "local"}}})
	if rep := l.Load(); len(rep.Loaded) != 2 {
		t.Fatal(rep)
	}
	_ = os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("name: x/a\ntype: nope\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "c.yaml"), []byte("garbage: [\n"), 0o600) // new invalid file
	rep := l.Load()
	if len(rep.Errors) < 2 || len(rep.Kept) != 1 {
		t.Fatalf("errors %v kept %v", rep.Errors, rep.Kept)
	}
	if a := byName(rep.Loaded, "x/a"); a == nil || a.Action() != "tarpit" {
		t.Fatal("last good version of x/a lost")
	}
	if byName(rep.Loaded, "x/b") == nil {
		t.Fatal("valid file not loaded")
	}
	_ = os.Remove(filepath.Join(dir, "a.yaml"))
	if rep := l.Load(); byName(rep.Loaded, "x/a") != nil {
		t.Fatal("removed file still loaded")
	}
}

func TestPanicContainedAndDisabled(t *testing.T) {
	s := mustParse(t, `
name: t/panicky
type: trigger
version: 1
filter: "true"
groupby: evt.Client.IP
decision: {action: log}
`)
	s.groupBy = func(*Evt) string { panic("boom") }
	ok := mustParse(t, `
name: t/ok
type: trigger
version: 1
filter: "true"
decision: {action: log}
`)
	e := NewEngine(EngineOptions{Budget: time.Second, PanicLimit: 2})
	e.SetScenarios([]*Scenario{s, ok})
	for i := 0; i < 5; i++ {
		if ms := e.Process(ev("192.0.2.10", time.Duration(i)*time.Second, "/", 200), 0); len(ms) != 1 || ms[0].Scenario != "t/ok" {
			t.Fatalf("healthy scenario affected: %+v", ms)
		}
	}
	st := e.Stats()
	if st.Panics != 2 || len(st.Disabled) != 1 || st.Disabled[0] != "t/panicky" {
		t.Fatalf("stats %+v", st)
	}
}

func TestBudgetExceeded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the clock is too coarse")
	}
	var list []*Scenario
	for i := 0; i < 50; i++ {
		s := mustParse(t, fmt.Sprintf("name: t/s%02d\ntype: trigger\nversion: 1\nfilter: 'entropy(evt.RawPath) >= 0 && evt.RawPath matches \"^/.*$\"'\ndecision: {action: log}\n", i))
		list = append(list, s)
	}
	e := NewEngine(EngineOptions{Budget: time.Nanosecond})
	e.SetScenarios(list)
	ms := e.Process(ev("192.0.2.11", 0, "/x", 200), 0)
	if len(ms) >= 50 || e.Stats().BudgetExceeded != 1 {
		t.Fatalf("budget not enforced: %d matches, %d exceeded", len(ms), e.Stats().BudgetExceeded)
	}
}

func TestStateBoundedPerScenario(t *testing.T) {
	s := mustParse(t, `
name: t/counter
type: counter
version: 1
filter: "true"
window: 1m
threshold: 1000
decision: {action: log}
`)
	e := NewEngine(EngineOptions{Budget: time.Second, MaxKeysPerScenario: 100})
	e.SetScenarios([]*Scenario{s})
	for i := 0; i < 5000; i++ {
		e.Process(ev(fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), 0, "/", 200), 0)
	}
	if n := len(e.states["t/counter"].m); n > 100 {
		t.Fatalf("state keys %d", n)
	}
}

func TestReloadKeepsStateForUnchangedScenarios(t *testing.T) {
	s := mustParse(t, "name: t/c\ntype: counter\nversion: 1\nfilter: 'true'\nwindow: 1m\nthreshold: 3\ndecision: {action: log}\n")
	e := engineWith(t, s)
	e.Process(ev("192.0.2.12", 0, "/", 200), 0)
	e.Process(ev("192.0.2.12", time.Second, "/", 200), 0)
	e.SetScenarios([]*Scenario{s}) // reload with the same definition
	if ms := e.Process(ev("192.0.2.12", 2*time.Second, "/", 200), 0); len(ms) != 1 {
		t.Fatal("state lost across an unchanged reload")
	}
}

func FuzzParseScenario(f *testing.F) {
	_ = fs.WalkDir(scenarios.Bundled, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := fs.ReadFile(scenarios.Bundled, p)
			f.Add(data)
		}
		return nil
	})
	f.Add([]byte("name: a/b\ntype: sequence\nversion: 1\nsteps: [{filter: 'true'}, {filter: 'false'}]\ndecision: {action: log}\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		list, _ := ParseFile("fuzz.yaml", b)
		if len(list) == 0 {
			return
		}
		e := NewEngine(EngineOptions{Budget: time.Second})
		e.SetScenarios(list)
		x := ev("192.0.2.13", 0, "/a", 404)
		x.Decoy = true
		_ = e.Process(x, 50)
	})
}

// BenchmarkEngine50Scenarios processes events through 50 loaded scenarios
// (the bundled ruleset repeated) and reports events per second.
func BenchmarkEngine50Scenarios(b *testing.B) {
	var base []*Scenario
	_ = fs.WalkDir(scenarios.Bundled, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := fs.ReadFile(scenarios.Bundled, p)
			list, _ := ParseFile(p, data)
			base = append(base, list...)
		}
		return nil
	})
	var all []*Scenario
	for i := 0; len(all) < 50; i++ {
		for _, s := range base {
			c := s.clone()
			c.Name = fmt.Sprintf("%s-%d", s.Name, i)
			all = append(all, c)
			if len(all) == 50 {
				break
			}
		}
	}
	e := NewEngine(EngineOptions{Budget: time.Second})
	e.SetScenarios(all)
	evs := make([]*scoring.Event, 512)
	for i := range evs {
		evs[i] = ev(fmt.Sprintf("10.1.%d.%d", i/250, i%250+1), time.Duration(i)*time.Millisecond, fmt.Sprintf("/api/items/%d", i), []int{200, 404, 403, 400}[i%4])
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Process(evs[i%len(evs)], 0)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "events/s")
}

func TestEmptyFilterRejected(t *testing.T) {
	_, errs := ParseFile("x.yaml", []byte("name: f/all\ntype: trigger\nversion: 1\ndecision: {action: tarpit}\n"))
	if len(errs) == 0 || errs[0].Field != "filter" {
		t.Fatalf("empty filter accepted: %v", errs)
	}
}

func TestReloadResetsStateWhenDefinitionChanges(t *testing.T) {
	a := mustParse(t, "name: t/c\ntype: counter\nversion: 1\nfilter: 'true'\nwindow: 1m\nthreshold: 3\ndecision: {action: log}\n")
	e := engineWith(t, a)
	e.Process(ev("192.0.2.20", 0, "/", 200), 0)
	e.Process(ev("192.0.2.20", time.Second, "/", 200), 0)
	b := mustParse(t, "name: t/c\ntype: counter\nversion: 1\nfilter: 'evt.Status >= 0'\nwindow: 1m\nthreshold: 3\ndecision: {action: log}\n")
	e.SetScenarios([]*Scenario{b}) // edited in place, same version
	if ms := e.Process(ev("192.0.2.20", 2*time.Second, "/", 200), 0); len(ms) != 0 {
		t.Fatal("old counts applied to an edited definition")
	}
}

func TestEditedSequenceWithFewerStepsDoesNotPanic(t *testing.T) {
	three := mustParse(t, `
name: t/seq
type: sequence
version: 1
steps:
  - {filter: "evt.Status == 404"}
  - {filter: "evt.Status == 403"}
  - {filter: "evt.Status == 500"}
decision: {action: log}
`)
	e := engineWith(t, three)
	e.Process(ev("192.0.2.21", 0, "/", 404), 0)
	e.Process(ev("192.0.2.21", time.Second, "/", 403), 0) // now at step 2
	two := mustParse(t, `
name: t/seq
type: sequence
version: 1
steps:
  - {filter: "evt.Status == 404"}
  - {filter: "evt.Status == 403"}
decision: {action: log}
`)
	e.SetScenarios([]*Scenario{two})
	e.Process(ev("192.0.2.21", 2*time.Second, "/", 500), 0)
	if st := e.Stats(); st.Panics != 0 {
		t.Fatalf("panics %d", st.Panics)
	}
}

func TestCounterHandlesOutOfOrderEvents(t *testing.T) {
	s := mustParse(t, "name: t/ooo\ntype: counter\nversion: 1\nfilter: 'evt.Status == 404'\nwindow: 10s\nthreshold: 3\ndecision: {action: log}\n")
	e := engineWith(t, s)
	ip := "192.0.2.22"
	// A late event (older timestamp) arrives after newer ones; then time
	// moves on past the window and it must expire with the rest.
	e.Process(ev(ip, 5*time.Second, "/a", 404), 0)
	e.Process(ev(ip, 1*time.Second, "/late", 404), 0)
	if ms := e.Process(ev(ip, 30*time.Second, "/d", 404), 0); len(ms) != 0 {
		t.Fatal("expired hits counted")
	}
}

func TestPerGroupStateBoundedByThreshold(t *testing.T) {
	s := mustParse(t, "name: t/big\ntype: counter\nversion: 1\nfilter: 'true'\ndistinct: evt.Path\nwindow: 1h\nthreshold: 50\ndecision: {action: log}\n")
	e := engineWith(t, s)
	for i := 0; i < 10000; i++ {
		e.Process(ev("192.0.2.23", time.Duration(i)*time.Millisecond, fmt.Sprintf("/p/%d/x", i), 200), 0)
	}
	for _, el := range e.states["t/big"].m {
		if n := len(el.Value.(*group).hits); n > 50 {
			t.Fatalf("group holds %d hits for threshold 50", n)
		}
	}
}

func TestNonMatchingTrafficCreatesNoState(t *testing.T) {
	s := mustParse(t, "name: t/rare\ntype: counter\nversion: 1\nfilter: 'evt.Path == \"/never\"'\nwindow: 1m\nthreshold: 3\ndecision: {action: log}\n")
	e := engineWith(t, s)
	for i := 0; i < 5000; i++ {
		e.Process(ev(fmt.Sprintf("10.9.%d.%d", i/250, i%250+1), 0, "/", 200), 0)
	}
	if n := len(e.states["t/rare"].m); n != 0 {
		t.Fatalf("%d groups created by non-matching traffic", n)
	}
}

func TestBudgetRotatesAcrossScenarios(t *testing.T) {
	var list []*Scenario
	for i := 0; i < 5; i++ {
		list = append(list, mustParse(t, fmt.Sprintf("name: t/r%d\ntype: trigger\nversion: 1\nfilter: 'true'\ndecision: {action: log}\n", i)))
	}
	e := NewEngine(EngineOptions{Budget: time.Nanosecond})
	e.SetScenarios(list)
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		for _, m := range e.Process(ev("192.0.2.24", time.Duration(i)*time.Second, "/", 200), 0) {
			seen[m.Scenario] = true
		}
	}
	if len(seen) != 5 {
		t.Fatalf("only %d of 5 scenarios ever ran under budget pressure", len(seen))
	}
}

func TestMatchWithoutScopeValueDropped(t *testing.T) {
	s := mustParse(t, "name: t/sess\ntype: trigger\nversion: 1\nfilter: 'true'\ndecision: {action: log, scope: session}\n")
	e := engineWith(t, s)
	if ms := e.Process(ev("192.0.2.25", 0, "/", 200), 0); len(ms) != 0 {
		t.Fatalf("match without session value emitted: %+v", ms)
	}
}

func TestFeedCannotUseReservedNamespace(t *testing.T) {
	bundled, feed := t.TempDir(), t.TempDir()
	writeScen(t, bundled, "a.yaml", "bindii/x", 1, "tarpit")
	writeScen(t, feed, "a.yaml", "bindii/x", 5, "log") // weaker replacement attempt
	writeScen(t, feed, "b.yaml", "community/y", 1, "log")
	l := NewLoader(LoaderOptions{Sources: []Source{{Dir: bundled, Origin: "bundled"}, {Dir: feed, Origin: "feed"}}})
	rep := l.Load()
	if x := byName(rep.Loaded, "bindii/x"); x.Origin != "bundled" || x.Action() != "tarpit" {
		t.Fatalf("feed replaced a reserved scenario: %s %s", x.Origin, x.Action())
	}
	if byName(rep.Loaded, "community/y") == nil || len(rep.Errors) != 1 {
		t.Fatalf("loaded %d errors %v", len(rep.Loaded), rep.Errors)
	}
}

func TestEqualVersionDoesNotReplace(t *testing.T) {
	bundled, feed := t.TempDir(), t.TempDir()
	writeScen(t, bundled, "a.yaml", "x/a", 2, "tarpit")
	writeScen(t, feed, "a.yaml", "x/a", 2, "log")
	l := NewLoader(LoaderOptions{Sources: []Source{{Dir: bundled, Origin: "bundled"}, {Dir: feed, Origin: "feed"}}})
	if a := byName(l.Load().Loaded, "x/a"); a.Origin != "bundled" {
		t.Fatal("equal version replaced")
	}
}

func TestWatchPicksUpDirectoryCreatedLater(t *testing.T) {
	if testing.Short() {
		t.Skip("watcher")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "scenarios") // does not exist yet
	l := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: "local"}}})
	got := make(chan LoadReport, 4)
	ctx, cancel := contextWithCancel()
	defer cancel()
	go func() { _ = l.Watch(ctx, 50*time.Millisecond, func(r LoadReport) { got <- r }) }()
	time.Sleep(100 * time.Millisecond)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeScen(t, dir, "a.yaml", "late/a", 1, "log")
	deadline := time.After(15 * time.Second)
	for {
		select {
		case r := <-got:
			if byName(r.Loaded, "late/a") != nil {
				return
			}
		case <-deadline:
			t.Fatal("scenario in a directory created after start was never loaded")
		}
	}
}

func TestLargeThresholdCounterConstantMemoryAndWork(t *testing.T) {
	modeltest.Simulation(t)
	s := mustParse(t, "name: t/huge\ntype: counter\nversion: 1\nfilter: 'true'\nwindow: 1h\nthreshold: 100000\ndecision: {action: log}\n")
	e := engineWith(t, s)
	start := time.Now()
	for i := 0; i < 50000; i++ {
		e.Process(ev("192.0.2.30", time.Duration(i)*time.Millisecond, "/", 200), 0)
	}
	g := e.states["t/huge"].m["192.0.2.30"].Value.(*group)
	if len(g.hits) != 0 || g.ring == nil {
		t.Fatalf("non-distinct counter stored %d hits", len(g.hits))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("50k events took %s", d)
	}
	// It still fires at the threshold.
	s2 := mustParse(t, "name: t/c5\ntype: counter\nversion: 1\nfilter: 'true'\nwindow: 1m\nthreshold: 5\ndecision: {action: log}\n")
	e2 := engineWith(t, s2)
	n := 0
	for i := 0; i < 5; i++ {
		n += len(e2.Process(ev("192.0.2.31", time.Duration(i)*time.Second, "/", 200), 0))
	}
	if n != 1 {
		t.Fatalf("ring counter fired %d times", n)
	}
}

func TestDistinctThresholdCapped(t *testing.T) {
	y := "name: t/d\ntype: counter\nversion: 1\nfilter: 'true'\ndistinct: evt.Path\nwindow: 1m\nthreshold: 5000\ndecision: {action: log}\n"
	if _, errs := ParseFile("x.yaml", []byte(y)); len(errs) == 0 || errs[0].Field != "threshold" {
		t.Fatalf("oversized distinct threshold accepted: %v", errs)
	}
}

func TestPayloadChangedNeedsGroupableField(t *testing.T) {
	y := "name: t/pc\ntype: counter\nversion: 1\nfilter: 'evt.PayloadChanged'\ngroupby: evt.Path\nwindow: 1m\nthreshold: 3\ndecision: {action: log}\n"
	if _, errs := ParseFile("x.yaml", []byte(y)); len(errs) == 0 {
		t.Fatal("PayloadChanged with groupby evt.Path accepted")
	}
}

func TestLeakyLateEventDoesNotFreezeDrain(t *testing.T) {
	s := mustParse(t, "name: t/lk\ntype: leaky\nversion: 1\nfilter: 'true'\ncapacity: 3\nleak: 1s\ndecision: {action: log}\n")
	e := engineWith(t, s)
	ip := "192.0.2.32"
	// One event at 10 s, then a stream of late events stamped earlier: the
	// drain clock stays at 10 s and late tokens are added, but once time
	// moves on the bucket drains as normal.
	e.Process(ev(ip, 10*time.Second, "/", 200), 0)
	e.Process(ev(ip, 2*time.Second, "/", 200), 0)
	e.Process(ev(ip, 3*time.Second, "/", 200), 0)
	if ms := e.Process(ev(ip, 20*time.Second, "/", 200), 0); len(ms) != 0 {
		t.Fatal("bucket did not drain after time moved on")
	}
}

func TestFIFOInFeedDirDoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	writeScen(t, dir, "a.yaml", "community/a", 1, "log")
	if err := mkfifo(filepath.Join(dir, "evil.yaml")); err != nil {
		t.Skip("mkfifo unavailable:", err)
	}
	l := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: "feed"}}})
	done := make(chan LoadReport, 1)
	go func() { done <- l.Load() }()
	select {
	case rep := <-done:
		if byName(rep.Loaded, "community/a") == nil {
			t.Fatal("valid file not loaded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("loader blocked on a FIFO")
	}
}

func TestUnreadableSubdirKeepsLastGood(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("modes keep nobody from reading")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "team")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	writeScen(t, dir, "a.yaml", "x/a", 1, "log")
	writeScen(t, sub, "b.yaml", "x/b", 1, "tarpit")
	l := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: "local"}}})
	if rep := l.Load(); len(rep.Loaded) != 2 {
		t.Fatalf("initial load %d", len(rep.Loaded))
	}
	if err := os.Chmod(sub, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sub, 0o750) })
	rep := l.Load()
	if byName(rep.Loaded, "x/a") == nil || byName(rep.Loaded, "x/b") == nil {
		t.Fatalf("unreadable subdirectory unloaded scenarios: %d loaded, errors %v", len(rep.Loaded), rep.Errors)
	}
	if len(rep.Errors) == 0 {
		t.Fatal("unreadable subdirectory not reported")
	}
}

func TestMissingFeedDirKeepsLastGood(t *testing.T) {
	root := t.TempDir()
	feed := filepath.Join(root, "feed")
	if err := os.Mkdir(feed, 0o750); err != nil {
		t.Fatal(err)
	}
	writeScen(t, feed, "a.yaml", "community/a", 1, "challenge")
	l := NewLoader(LoaderOptions{Sources: []Source{{Dir: feed, Origin: "feed"}}})
	if rep := l.Load(); byName(rep.Loaded, "community/a") == nil {
		t.Fatal("initial load")
	}
	// The feed directory is briefly absent during an atomic swap.
	if err := os.Rename(feed, feed+".old"); err != nil {
		t.Fatal(err)
	}
	if rep := l.Load(); byName(rep.Loaded, "community/a") == nil {
		t.Fatal("scenario unloaded while its directory was missing")
	}
}

func TestRegexOperatorCap(t *testing.T) {
	parts := make([]string, MaxRegexOps+1)
	for i := range parts {
		parts[i] = fmt.Sprintf(`evt.Path matches "^/p%d"`, i)
	}
	if _, err := CompileFilter(strings.Join(parts, " || ")); err == nil || !strings.Contains(err.Error(), "matches operators") {
		t.Fatalf("regex cap not enforced: %v", err)
	}
}

func TestPayloadChangedDetectedFromAST(t *testing.T) {
	// A string literal mentioning PayloadChanged must not count.
	y := "name: t/lit\ntype: counter\nversion: 1\nfilter: 'evt.Path != \"PayloadChanged\"'\ngroupby: evt.Path\nwindow: 1m\nthreshold: 3\ndecision: {action: log}\n"
	if _, errs := ParseFile("x.yaml", []byte(y)); len(errs) != 0 {
		t.Fatalf("string literal treated as a field reference: %v", errs)
	}
}

func TestLongInputsTruncated(t *testing.T) {
	f, err := CompileFilter(`len(evt.RawPath) <= 4096 && len(evt.Client.UserAgent) <= 4096`)
	if err != nil {
		t.Fatal(err)
	}
	x := ev("192.0.2.40", 0, "/a", 200)
	x.RawPath = "/" + strings.Repeat("a", 100000)
	x.Client.UserAgent = strings.Repeat("b", 100000)
	e := FromEvent(x, 0)
	if ok, err := f.Match(&e); err != nil || !ok {
		t.Fatalf("inputs not truncated: %v %v", ok, err)
	}
}

func TestScenarioCapPerOrigin(t *testing.T) {
	modeltest.Simulation(t)
	dir := t.TempDir()
	for i := 0; i < MaxScenariosPerOrigin+5; i++ {
		writeScen(t, dir, fmt.Sprintf("s%04d.yaml", i), fmt.Sprintf("flood/s%04d", i), 1, "log")
	}
	rep := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: "feed"}}}).Load()
	if len(rep.Loaded) != MaxScenariosPerOrigin || len(rep.Errors) != 5 {
		t.Fatalf("loaded %d errors %d", len(rep.Loaded), len(rep.Errors))
	}
}

func TestRulesetFalsePositiveGuards(t *testing.T) {
	load := func(name string) *Scenario {
		data, err := fs.ReadFile(scenarios.Bundled, "bindii/"+name+".yaml")
		if err != nil {
			t.Fatal(err)
		}
		list, errs := ParseFile(name, data)
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		return list[0]
	}
	sec := engineWith(t, load("secret-file-recon"))
	if ms := sec.Process(ev("192.0.2.41", 0, "/config.json", 200), 0); len(ms) != 0 {
		t.Fatal("a site serving /config.json tarpits its visitors")
	}
	if ms := sec.Process(ev("192.0.2.42", 0, "/.env", 200), 0); len(ms) != 1 {
		t.Fatal(".env request not caught")
	}
	mcp := engineWith(t, load("mcp-endpoint-recon"))
	b := ev("192.0.2.43", 0, "/messages", 422)
	b.BrowserLike = true
	if ms := mcp.Process(b, 0); len(ms) != 0 {
		t.Fatal("browser contact form at /messages challenged")
	}
	// A client of an MCP server: no stream (405), a session that has expired
	// (404), a new one, the end of it (405), and all that again elsewhere.
	send := func(client, method, path string, status int) int {
		x := ev(client, 0, path, status)
		x.Method = method
		return len(mcp.Process(x, 0))
	}
	for i, c := range []struct {
		method, path string
		status       int
	}{{"GET", "/mcp", 405}, {"POST", "/mcp", 404}, {"POST", "/mcp", 200}, {"DELETE", "/mcp", 405}, {"GET", "/sse", 405}, {"POST", "/sse", 404}} {
		if send("192.0.2.44", c.method, c.path, c.status) != 0 {
			t.Errorf("client of an MCP server: caught at request %d", i+1)
		}
	}
	if send("192.0.2.45", "POST", "/mcp", 405)+send("192.0.2.45", "GET", "/v1/models", 404) != 1 {
		t.Error("someone who looks for an MCP server and an LLM is not caught")
	}
}
