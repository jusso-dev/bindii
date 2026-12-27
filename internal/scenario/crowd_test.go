package scenario

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// signIn is an attempt to sign in: by whom, when, and whether it worked.
type signIn struct {
	ip, user, password string
	at                 time.Duration
	ok                 bool
	browser            string // or the one that all have
}

func (s signIn) event() *scoring.Event {
	x := ev(s.ip, s.at, "/login", 401)
	x.Method, x.ContentType, x.Took = "POST", "application/x-www-form-urlencoded", 20*time.Millisecond
	x.Client.CorrelationKey = "the browser of all" + s.browser
	x.SetText("/login", "", []byte("user="+s.user+"&password="+s.password))
	if s.ok {
		x.SetStatus(303)
		x.SetAnswer("", "/start")
	}
	return x
}

// held runs them through the bundled scenarios, but for some, and returns how many
// attempts each address had made when it was held.
func held(t *testing.T, all []signIn, but ...string) map[string]int {
	t.Helper()
	sort.SliceStable(all, func(i, j int) bool { return all[i].at < all[j].at })
	e, n, out := bundled(t), map[string]int{}, map[string]int{}
	for _, s := range all {
		x := s.event()
		n[s.ip]++
		for _, m := range run(e, x) {
			if m.Action == "log" || slices.Contains(but, m.Scenario) {
				continue
			}
			if m.Key.Kind == scoring.KeyIP {
				m.From = append(m.From, x.Client.IP)
			}
			for _, a := range m.From {
				if _, ok := out[a.String()]; !ok {
					out[a.String()] = n[a.String()]
				}
			}
			if len(m.From) == 0 {
				out["everybody"]++
			}
		}
	}
	return out
}

// people sign in from so many addresses within a time, one in four with a mistake
// or more, as people do.
func people(r *rand.Rand, net string, addresses, each int, within time.Duration) (all []signIn) {
	for a := range addresses {
		for p := range each {
			at := time.Duration(r.Int64N(int64(within)))
			user := fmt.Sprintf("%s-%d-%d", net, a, p)
			for i, wrong := 0, []int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 2, 4}[r.IntN(20)]; i <= wrong; i++ {
				all = append(all, signIn{fmt.Sprintf("%s.%d.%d", net, a/250, 1+a%250), user, fmt.Sprintf("%s-%x%d", kitchen[(a+p)%24], a*7919+p*104729, wrong-i), at, i == wrong, ""})
				at += 4*time.Second + time.Duration(r.Int64N(int64(6*time.Second)))
			}
		}
	}
	return all
}

// guesses are the attempts of somebody with many addresses.
func guesses(r *rand.Rand, net string, addresses, each int, within time.Duration) (all []signIn) {
	for i := range addresses * each {
		at := within * time.Duration(i) / time.Duration(addresses*each)
		all = append(all, signIn{fmt.Sprintf("%s.0.%d", net, 1+i%addresses), kitchen[r.IntN(24)], kitchen[r.IntN(24)] + kitchen[r.IntN(24)] + fmt.Sprint(i), at, false, ""})
	}
	return all
}

// Many visitors have the same browser. That some of them mistype their password
// is no sign that they are one, trying things out from many addresses.
func TestCrowdWithOneBrowser(t *testing.T) {
	for name, c := range map[string]struct {
		addresses, each int
		within          time.Duration
		most            int // held in all runs together, by chance: it was one in twenty
	}{
		"a busy site":                  {600, 1, 5 * time.Minute, 0},
		"offices in the morning":       {20, 20, 5 * time.Minute, 0},
		"a few offices":                {6, 30, 5 * time.Minute, 0},
		"a site that is less busy":     {60, 1, 5 * time.Minute, 3},
		"everybody after a relaunch":   {1000, 1, 2 * time.Minute, 0},
		"the offices of one big group": {60, 40, 15 * time.Minute, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := 0
			for seed := range uint64(8) {
				all := people(rand.New(rand.NewPCG(seed, 1)), "10.1", c.addresses, c.each, c.within) // #nosec G404 -- the same each time
				h := held(t, all)
				if n += len(h); n > c.most {
					t.Errorf("seed %d: held after so many attempts: %v", seed, h)
				}
			}
		})
	}
}

// Somebody with many addresses and the browser that everybody has. Visitors who
// mistype their password three times meanwhile cannot be told from them.
func TestGuessesInACrowd(t *testing.T) {
	const within = 5 * time.Minute
	for name, c := range map[string]struct {
		visitors, addresses, each int
		most                      int // attempts until an address is held
		innocent                  int // visitors held
	}{
		"nobody else there":           {0, 20, 20, 5, 0},
		"a few others":                {10, 20, 20, 5, 1},
		"many others":                 {60, 20, 20, 5, 5},
		"one address, a busy site":    {600, 1, 60, 45, 0}, // for what it does alone
		"many addresses, a busy site": {600, 20, 60, 8, 45},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range uint64(6) {
				r := rand.New(rand.NewPCG(seed, 2)) // #nosec G404 -- the same each time
				h := held(t, append(people(r, "10.1", c.visitors, 1, within), guesses(r, "10.2", c.addresses, c.each, within)...))
				most, caught, innocent := 0, 0, 0
				for ip, n := range h {
					if ip[:4] == "10.2" {
						caught, most = caught+1, max(most, n)
					} else if ip != "everybody" {
						innocent++
					}
				}
				if caught < c.addresses || most > c.most || innocent > c.innocent {
					t.Errorf("seed %d: %d of %d addresses held, the last after %d attempts, and %d visitors", seed, caught, c.addresses, most, innocent)
				}
			}
		})
	}
}

// If one address is held for what it did, the others with the browser had no part
// in it, and are counted as visitors when it is decided about the fingerprint.
func TestCrowdHasNoPart(t *testing.T) {
	r := rand.New(rand.NewPCG(4, 4)) // #nosec G404 -- the same each time
	all := append(people(r, "10.1", 200, 1, 3*time.Minute), guesses(r, "10.2", 1, 90, 3*time.Minute)...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].at < all[j].at })
	e, matches := bundled(t), 0
	for _, s := range all {
		for _, m := range run(e, s.event()) {
			if m.Key.Kind != scoring.KeyCorrelation || m.Action == "log" {
				continue
			}
			matches++
			if len(m.From) != 1 || m.From[0].String() != "10.2.0.1" {
				t.Errorf("%s holds %v", m.Scenario, m.From)
			}
			if len(m.Took) > 6 { // before there were enough to see that they are a crowd
				t.Errorf("%s: %d took part", m.Scenario, len(m.Took))
			}
		}
	}
	if matches == 0 {
		t.Error("nobody was held")
	}
}

// A class or a school signs in from one address when a lesson begins. Every fourth
// pupil mistypes the password. More than sixty mistakes in ten minutes are too many
// even so, but then a browser is only asked to pass a challenge.
func TestSchoolSignsIn(t *testing.T) {
	for name, c := range map[string]struct {
		pupils int
		within time.Duration
		many   bool // mistakes
	}{
		"a class, within a minute":         {30, time.Minute, false},
		"a class, within five":             {30, 5 * time.Minute, false},
		"three classes":                    {90, 3 * time.Minute, false},
		"a small school, within an hour":   {300, time.Hour, false},
		"a small school, all at once":      {300, 5 * time.Minute, true},
		"a big school, within ten minutes": {1000, 10 * time.Minute, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var but []string
			if c.many {
				but = []string{"bindii/credential-guessing"}
			}
			n := 0
			for seed := range uint64(12) {
				all := people(rand.New(rand.NewPCG(seed, 7)), "10.1", 1, c.pupils, c.within) // #nosec G404 -- the same each time
				if h := held(t, all, but...); len(h) > 0 {
					n++
				}
			}
			if n > 0 {
				t.Errorf("held on %d of 12 mornings", n)
			}
		})
	}
}

// Somebody who guesses passwords is held where many people sign in, too, and with
// accounts of their own to look like many.
func TestGuessesAmongPeople(t *testing.T) {
	const school, within = "10.1.0.1", 5 * time.Minute
	word := func(r *rand.Rand, i int) string { return kitchen[r.IntN(24)] + kitchen[r.IntN(24)] + fmt.Sprint(i) }
	for name, c := range map[string]struct {
		pupils int
		each   func(r *rand.Rand, i int) signIn // every two seconds
		most   int
	}{
		"passwords of one user":              {0, func(r *rand.Rand, i int) signIn { return signIn{user: "head", password: word(r, i)} }, 15},
		"passwords of one user, in a school": {100, func(r *rand.Rand, i int) signIn { return signIn{user: "head", password: word(r, i)} }, 20},
		"a list of users and passwords": {0, func(r *rand.Rand, i int) signIn {
			return signIn{user: fmt.Sprint("user", i), password: word(r, i), ok: i%50 == 49}
		}, 15},
		"a list of users and passwords, in a school": {100, func(r *rand.Rand, i int) signIn {
			return signIn{user: fmt.Sprint("user", i), password: word(r, i), ok: i%50 == 49}
		}, 40},
		"four for each user, and accounts of their own": {0, func(r *rand.Rand, i int) signIn {
			if i%5 == 0 {
				return signIn{user: fmt.Sprint("mine", i/5%20), password: "right", ok: true}
			}
			return signIn{user: fmt.Sprint("user", i/5), password: word(r, i)}
		}, 25},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range uint64(6) {
				r := rand.New(rand.NewPCG(seed, 8)) // #nosec G404 -- the same each time
				all, n, at := []signIn{}, 0, 0
				if c.pupils > 0 {
					all = people(r, "10.1", 1, c.pupils, within)
				}
				for i := range 150 {
					x := c.each(r, i)
					x.ip, x.at, x.browser = school, time.Duration(i)*2*time.Second, ", but for this one"
					all = append(all, x)
				}
				sort.SliceStable(all, func(i, j int) bool { return all[i].at < all[j].at })
				e := bundled(t)
				for _, s := range all {
					if s.browser != "" {
						n++
					}
					for _, m := range run(e, s.event()) {
						if m.Action != "log" && at == 0 && s.browser != "" {
							at = n
						}
					}
				}
				if at == 0 || at > c.most {
					t.Errorf("seed %d: held after %d of 150 attempts", seed, at)
				}
			}
		})
	}
}
