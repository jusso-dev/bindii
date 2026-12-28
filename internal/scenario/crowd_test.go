package scenario

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"

	"github.com/jusso-dev/bindii/internal/modeltest"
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
	body := []byte("user=" + s.user + "&password=" + s.password)
	x.SetText("/login", "", body)
	if s.ok {
		x.SetStatus(303)
		x.SetAnswer("", "/start")
	}
	x.SearchGuess("", body, false)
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
		most            int // held in all runs together, by chance: it was one in twenty, and nearly every office
	}{
		"a busy site":                  {600, 1, 5 * time.Minute, 0},
		"offices in the morning":       {20, 20, 5 * time.Minute, 0},
		"a few offices":                {6, 30, 5 * time.Minute, 0},
		"a site that is less busy":     {60, 1, 5 * time.Minute, 3},
		"everybody after a relaunch":   {1000, 1, 2 * time.Minute, 0},
		"the offices of one big group": {60, 40, 15 * time.Minute, 2},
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
		"one address, a busy site":    {600, 1, 60, 25, 0}, // for what it does alone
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

// People fill in a form, and correct it when it is refused: the staff of shops with
// the same browser, a department behind one address, visitors at home.
func TestFormsThatAreRefusedNowAndThen(t *testing.T) {
	for name, c := range map[string]struct {
		addresses, each int
		every           time.Duration
		wrong           float64
		most            int // held in all runs together, by chance
	}{
		"forty shops of five, every tenth": {40, 5, time.Minute, .1, 0},
		"forty shops of five, every fifth": {40, 5, time.Minute, .2, 2},
		"a department of 100, every fifth": {1, 100, time.Minute, .2, 0},
		"a department of 300, every tenth": {1, 300, time.Minute, .1, 0},
		"3,000 visitors, every fifth":      {3000, 1, 10 * time.Minute, .2, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := 0
			for seed := range uint64(4) {
				n += len(heldForForms(t, forms(rand.New(rand.NewPCG(seed, 3)), c.addresses, c.each, c.every, c.wrong))) // #nosec G404 -- the same each time
			}
			if n > c.most {
				t.Errorf("%d of %d addresses were held", n, 4*c.addresses)
			}
		})
	}
}

// Whoever tries out what the form takes, from many addresses, is held as before,
// next to a few visitors with the same browser, too.
func TestFormsThatSomebodyTriesOut(t *testing.T) {
	for name, shops := range map[string]int{"alone": 0, "next to ten shops": 10} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range uint64(4) {
				r := rand.New(rand.NewPCG(seed, 4)) // #nosec G404 -- the same each time
				all := forms(r, shops, 1, time.Minute, .1)
				for i := range 200 {
					all = append(all, form{time.Duration(i) * time.Second, fmt.Sprintf("10.2.0.%d", 1+i%20),
						fmt.Sprintf(`{"%s":%d,"%s":["%s"]}`, kitchen[r.IntN(24)], i, kitchen[r.IntN(24)], kitchen[r.IntN(24)]), 422})
				}
				caught := 0
				for ip := range heldForForms(t, all) {
					if ip[:4] == "10.2" {
						caught++
					}
				}
				if caught < 20 {
					t.Errorf("seed %d: %d of 20 addresses held", seed, caught)
				}
			}
		})
	}
}

// One address that tries out what the form takes is held soon, whatever others with
// the same browser send there. They are left alone, but for one or another who has
// just been refused as well.
func TestFormsThatOneOfManyTriesOut(t *testing.T) {
	modeltest.Simulation(t)
	const attacker = "10.2.0.1"
	var after []int
	others := 0
	for seed := range uint64(12) {
		r := rand.New(rand.NewPCG(seed, 7)) // #nosec G404 -- the same each time
		all := forms(r, 25, 4, 30*time.Second, .1)
		for i := range 120 {
			all = append(all, form{2*time.Minute + time.Duration(i)*2*time.Second, attacker,
				fmt.Sprintf(`{"%s":%d,"%s":["%s"]}`, kitchen[r.IntN(24)], i, kitchen[r.IntN(24)], kitchen[r.IntN(24)]), 422})
		}
		h := heldForForms(t, all)
		if h[attacker] == 0 {
			h[attacker] = 120
		}
		after = append(after, h[attacker])
		others += len(h) - 1
	}
	if others > 4 {
		t.Errorf("%d of 300 others are held as well", others)
	}
	slices.Sort(after)
	if median := after[len(after)/2]; median > 15 {
		t.Errorf("held after %v requests", after)
	}
}

type form struct {
	at     time.Duration
	ip     string
	body   string
	status int
}

func forms(r *rand.Rand, addresses, each int, every time.Duration, wrong float64) (all []form) {
	for a := range addresses {
		for p := range each {
			for at := time.Duration(r.Int64N(int64(every))); at < 10*time.Minute; at += every/2 + time.Duration(r.Int64N(int64(every))) {
				name, street := kitchen[r.IntN(24)]+" "+kitchen[r.IntN(24)], kitchen[r.IntN(24)]+" street "+fmt.Sprint(r.IntN(200))
				for refused := true; refused; at += 8*time.Second + time.Duration(r.Int64N(int64(12*time.Second))) {
					phone, status := fmt.Sprint(400000000+r.IntN(99999999)), 201
					if refused = r.Float64() < wrong; refused {
						phone, status = phone[:5], 422
					}
					all = append(all, form{at, fmt.Sprintf("10.1.%d.%d", a/250, 1+a%250), fmt.Sprintf(`{"name":"%s","street":"%s","phone":"%s","clerk":%d}`, name, street, phone, p), status})
				}
			}
		}
	}
	return all
}

// event is the form as all with the same browser send it.
func (f form) event() *scoring.Event {
	x := ev(f.ip, f.at, "/api/orders", f.status)
	x.Method, x.ContentType, x.Took = "POST", "application/json", 40*time.Millisecond
	x.Client.CorrelationKey = "the browser of all"
	x.SetText("/api/orders", "", []byte(f.body))
	x.SearchGuess("", []byte(f.body), false)
	return x
}

// heldForForms returns how many forms each address had sent when it was held.
func heldForForms(t *testing.T, all []form) map[string]int {
	t.Helper()
	sort.SliceStable(all, func(i, j int) bool { return all[i].at < all[j].at })
	e, n, out := bundled(t), map[string]int{}, map[string]int{}
	for _, f := range all {
		n[f.ip]++
		for _, m := range run(e, f.event()) {
			if m.Action == "log" {
				continue
			}
			for _, a := range m.From {
				if ip := a.String(); out[ip] == 0 {
					out[ip] = n[ip]
				}
			}
		}
	}
	return out
}

// lookUps are pages of a folder that somebody asks for by name.
func lookUps(r *rand.Rand, net, folder string, addresses, each int, every time.Duration, missing float64) (all []form) {
	for a := range addresses {
		for range each {
			for at := time.Duration(r.Int64N(int64(every))); at < 10*time.Minute; at += every/2 + time.Duration(r.Int64N(int64(every))) {
				status := 200
				if r.Float64() < missing {
					status = 404
				}
				all = append(all, form{at, fmt.Sprintf("%s.%d.%d", net, a/250, 1+a%250), folder + kitchen[r.IntN(24)] + "-" + kitchen[r.IntN(24)] + "-" + kitchen[r.IntN(24)], status})
			}
		}
	}
	return all
}

func heldForLookUps(t *testing.T, all []form) map[string]bool {
	t.Helper()
	sort.SliceStable(all, func(i, j int) bool { return all[i].at < all[j].at })
	e, out := bundled(t), map[string]bool{}
	for _, f := range all {
		x := ev(f.ip, f.at, f.body, f.status)
		x.Took = 40 * time.Millisecond
		x.Client.CorrelationKey = "the browser of all"
		x.SetText(f.body, "", nil)
		for _, m := range run(e, x) {
			if m.Action == "log" {
				continue
			}
			for _, a := range m.From {
				out[a.String()] = true
			}
		}
	}
	return out
}

// The staff of forty shops look items up by their codes, some of which nobody knows.
func TestLookUpsOfShops(t *testing.T) {
	modeltest.Simulation(t)
	for _, missing := range []float64{.03, .1} {
		for seed := range uint64(4) {
			r := rand.New(rand.NewPCG(seed, 5)) // #nosec G404 -- the same each time
			if h := heldForLookUps(t, lookUps(r, "10.1", "/api/items/", 40, 5, 20*time.Second, missing)); len(h) > 0 {
				t.Errorf("seed %d, %.0f%% unknown: %d shops were held", seed, 100*missing, len(h))
			}
		}
	}
}

// Whoever looks for pages that nobody told them of, from many addresses, is held as
// before: in a folder of their own, and at the top of a site that others visit.
func TestLookUpsOfSomebodyWhoSearches(t *testing.T) {
	modeltest.Simulation(t)
	for name, c := range map[string]struct {
		folder  string
		missing float64
		others  string // where visitors with the same browser are
	}{
		"in a folder":                       {"/admin/", 1, ""},
		"in a folder, half of it is there":  {"/admin/", .5, ""},
		"in a folder, others are elsewhere": {"/admin/", .9, "/shop/"},
		"at the top, where others are":      {"/", .9, "/"},
	} {
		for seed := range uint64(4) {
			r := rand.New(rand.NewPCG(seed, 6)) // #nosec G404 -- the same each time
			all := lookUps(r, "10.2", c.folder, 20, 1, 15*time.Second, c.missing)
			if c.others != "" {
				all = append(all, lookUps(r, "10.1", c.others, 60, 1, 15*time.Second, 0)...)
			}
			caught := 0
			for ip := range heldForLookUps(t, all) {
				if ip[:4] == "10.2" {
					caught++
				}
			}
			if caught < 18 {
				t.Errorf("%s, seed %d: %d of 20 addresses held", name, seed, caught)
			}
		}
	}
}

// drafts are what a page sends to be checked while somebody fills in a form, after
// each field or after every four letters. The application refuses all but the last.
func drafts(r *rand.Rand, ip string, at, pause time.Duration, letters int) (all []form, end time.Duration) {
	word := func() string { return kitchen[r.IntN(24)] }
	names := []string{"name", "street", "town", "phone", "email"}
	full := []string{word() + " " + word(), word() + " street " + fmt.Sprint(1+r.IntN(200)), word() + "ville", fmt.Sprint(400000000 + r.IntN(99999999)), word() + "@" + word() + ".example"}
	body := func(have []string) string {
		b := ""
		for i, v := range have {
			b += fmt.Sprintf(",%q:%q", names[i], v)
		}
		return "{" + b[1:] + "}"
	}
	have := make([]string, len(full))
	for f, value := range full {
		for n := min(letters, len(value)); have[f] != value; n = min(n+letters, len(value)) {
			have[f] = value[:n]
			all = append(all, form{at, ip, body(have), 422})
			at += pause/2 + time.Duration(r.Int64N(int64(pause)))
		}
	}
	all[len(all)-1].status = 200
	return all, at
}

func TestFormsThatAreCheckedMeanwhile(t *testing.T) {
	modeltest.Simulation(t)
	for name, c := range map[string]struct {
		addresses, each int
		every, pause    time.Duration
		letters         int
		most            int // addresses held in all runs together, by chance
	}{
		"one person, while typing":        {1, 1, 3 * time.Minute, 1500 * time.Millisecond, 4, 0},
		"an office, while typing":         {1, 5, 3 * time.Minute, 1500 * time.Millisecond, 4, 0},
		"an office, after each field":     {1, 20, 3 * time.Minute, 5 * time.Second, 100, 0},
		"forty shops, after each field":   {40, 2, 3 * time.Minute, 5 * time.Second, 100, 16},
		"a hundred homes, while typing":   {100, 1, 10 * time.Minute, 1500 * time.Millisecond, 4, 6},
		"a hundred homes, after a field":  {100, 1, 10 * time.Minute, 5 * time.Second, 100, 2},
		"a few homes, after two of three": {5, 1, 2 * time.Minute, 3 * time.Second, 7, 0},
		"an office, all at once":          {1, 20, 2 * time.Minute, 1500 * time.Millisecond, 4, 0},
		"ten offices":                     {10, 10, 3 * time.Minute, 1500 * time.Millisecond, 4, 4},
		"one who types fast":              {1, 1, 20 * time.Second, 200 * time.Millisecond, 1, 0},
		"a thousand homes, while typing":  {1000, 1, 10 * time.Minute, 1500 * time.Millisecond, 4, 8},
	} {
		n := 0
		for seed := range uint64(4) {
			r := rand.New(rand.NewPCG(seed, 9)) // #nosec G404 -- the same each time
			var all []form
			for a := range c.addresses {
				for range c.each {
					for at := time.Duration(r.Int64N(int64(c.every))); at < 10*time.Minute; at += c.every/2 + time.Duration(r.Int64N(int64(c.every))) {
						var more []form
						more, at = drafts(r, fmt.Sprintf("10.1.%d.%d", a/250, 1+a%250), at, c.pause, c.letters)
						all = append(all, more...)
					}
				}
			}
			n += len(heldForForms(t, all))
		}
		if n > c.most {
			t.Errorf("%s: %d of %d addresses were held", name, n, 4*c.addresses)
		}
	}
}

// Fifteen homes begin the form within half a minute. Nobody has done enough to be
// held, but there must be no match either, because all with the browser would have
// to pass a challenge.
func TestFormsThatManyBegin(t *testing.T) {
	modeltest.Simulation(t)
	for seed := range uint64(8) {
		r := rand.New(rand.NewPCG(seed, 13)) // #nosec G404 -- the same each time
		var all []form
		for a := range 15 {
			for at := time.Duration(r.Int64N(int64(30 * time.Second))); at < 5*time.Minute; at += 5*time.Second + time.Duration(r.Int64N(int64(30*time.Second))) {
				var more []form
				more, at = drafts(r, fmt.Sprint("10.1.0.", 1+a), at, 1500*time.Millisecond, 4)
				all = append(all, more...)
			}
		}
		sort.SliceStable(all, func(i, j int) bool { return all[i].at < all[j].at })
		e := bundled(t)
		for _, f := range all {
			if names := acted(run(e, f.event())); len(names) > 0 {
				t.Fatalf("seed %d: %v after %s", seed, names, f.at)
			}
		}
	}
}

// Somebody types the same few forms again before each code that they try. The first of a
// form is taken back when it goes on, but not so often that the codes are lost among them,
// and not for another browser than the one that sent it.
func TestFormsThatHideWhatIsTriedOut(t *testing.T) {
	for name, first := range map[string]string{"one browser": "the browser of all", "the first step with another": "another"} {
		e, at, held := bundled(t), time.Duration(0), 0
		send := func(browser, body string) {
			f := form{at, "10.1.0.1", body, 422}
			x := f.event()
			x.Client.CorrelationKey = browser
			if len(acted(run(e, x))) > 0 {
				held++
			}
		}
		typed := func(n int) {
			for step := range 3 {
				browser := "the browser of all"
				if step == 0 {
					browser = first
				}
				send(browser, fmt.Sprintf(`{"note":"%s%s"}`, kitchen[n%9], strings.Repeat("x", 1+step)))
				at += 110 * time.Millisecond
			}
		}
		for n := range 9 {
			typed(n)
			at += 6 * time.Second
		}
		for i := 0; i < 40 && held == 0; i++ {
			typed(2 * i)
			typed(2*i + 1)
			send("the browser of all", fmt.Sprintf(`{"voucher":"%s%d"}`, kitchen[i%24], 1000+i*37))
			at += time.Second
		}
		if held == 0 {
			t.Errorf("%s: forty codes in a minute, and nobody is held", name)
		}
	}
}

// An agent that knows a good request, and changes, empties, adds or leaves out
// something each time, is held as if there were no such pages.
func TestFormsThatAnAgentChanges(t *testing.T) {
	modeltest.Simulation(t)
	names := []string{"name", "price", "size", "colour", "email", "town"}
	for _, fields := range []int{2, 4, 6} {
		var after []int
		for seed := range uint64(20) {
			r := rand.New(rand.NewPCG(seed, 10)) // #nosec G404 -- the same each time
			var all []form
			for i := range 200 {
				doc := map[string]any{}
				for _, f := range names[:fields] {
					doc[f] = "tea"
				}
				for range 1 + r.IntN(2) {
					switch f := names[r.IntN(fields)]; r.IntN(5) {
					case 0:
						delete(doc, f)
					case 1:
						doc[f] = ""
					case 2:
						doc[f] = r.IntN(1000)
					case 3:
						doc[f] = "tea" + kitchen[r.IntN(24)]
					case 4:
						doc[kitchen[r.IntN(12)]] = true
					}
				}
				body, _ := json.Marshal(doc)
				all = append(all, form{time.Duration(i) * 1200 * time.Millisecond, "10.2.0.1", string(body), 422})
			}
			n := heldForForms(t, all)["10.2.0.1"]
			if n == 0 {
				n = 999
			}
			after = append(after, n)
		}
		slices.Sort(after)
		if after[len(after)/2] > 25 || after[len(after)-1] > 60 {
			t.Errorf("%d fields: held after %v requests", fields, after)
		}
	}
}

// Of three thousand visitors who go through a form with six pages, some are
// refused several times in a row. They have the same browser, and are not one.
func TestFormsWithManyPages(t *testing.T) {
	modeltest.Simulation(t)
	held := 0
	for seed := range uint64(2) {
		r := rand.New(rand.NewPCG(seed, 11)) // #nosec G404 -- the same each time
		var all []form
		for a := range 1500 {
			at := time.Duration(r.Int64N(int64(10 * time.Minute)))
			for page := range 6 {
				for refused := true; refused; at += 8*time.Second + time.Duration(r.Int64N(int64(12*time.Second))) {
					status := 200
					if refused = r.Float64() < .3; refused {
						status = 422
					}
					all = append(all, form{at, fmt.Sprintf("10.1.%d.%d", a/250, 1+a%250), fmt.Sprintf(`{"page":%d,"a":"%s","b":"%s%d"}`, page, kitchen[r.IntN(24)], kitchen[r.IntN(24)], r.IntN(1000)), status})
				}
			}
		}
		held += len(heldForForms(t, all))
	}
	if held > 140 { // about one in thirty; it was one in fourteen
		t.Errorf("%d of 3,000 were held", held)
	}
}

// Five who try things out, one request a second in turn, get a little further
// among others with the same browser, but not if they use tricks.
func TestSomeWhoTryThingsOutAmongMany(t *testing.T) {
	for name, c := range map[string]struct {
		others, least, most int
		format              string
	}{
		"alone":                      {0, 12, 20, `{"q":"%s %s %d"}`},
		"among others":               {10, 34, 40, `{"q":"%s %s %d"}`},
		"among others, with a trick": {10, 12, 28, `{"q":"%%2527%s%%2520%s %d"}`},
	} {
		var all []form
		for i := range 200 {
			at := time.Duration(i) * time.Second
			for h := range c.others {
				all = append(all, form{at + time.Duration(h)*50*time.Millisecond, fmt.Sprint("10.1.0.", 1+h), fmt.Sprintf(`{"q":"%s %d"}`, kitchen[(i+h)%24], h), 200})
			}
			all = append(all, form{at + 700*time.Millisecond, fmt.Sprint("10.2.0.", 1+i%5), fmt.Sprintf(c.format, kitchen[i%24], kitchen[i*7%24], i), 422})
		}
		n := 0
		for ip, after := range heldForForms(t, all) {
			if ip[:4] == "10.1" {
				t.Errorf("%s: %s is held", name, ip)
			}
			n += after
		}
		if n < c.least || n > c.most {
			t.Errorf("%s: %d requests before all are held", name, n)
		}
	}
}

// Twelve addresses send four things each that they may not send. That others with
// the same browser are served is no excuse where addresses are counted.
func TestFewTriesFromEachAddress(t *testing.T) {
	var all []form
	for i := range 48 {
		at := time.Duration(i) * 4 * time.Second
		for h := range 10 {
			all = append(all, form{at + time.Duration(h)*50*time.Millisecond, fmt.Sprint("10.1.0.", 1+h), fmt.Sprintf(`{"name":"%s","n":%d}`, kitchen[(i+h)%24], h), 200})
		}
		all = append(all, form{at + time.Second, fmt.Sprint("10.2.0.", 1+i%12), fmt.Sprintf(`{"name":"%s %s","n":%d}`, kitchen[i%24], kitchen[i*7%24], i), 403})
	}
	if caught := heldForForms(t, all); len(caught) != 12 || caught["10.1.0.1"] > 0 {
		t.Errorf("held: %v", caught)
	}
}

// Forty branches of a company use an application in which some links are old, and
// some lead to pages that are not for everybody. Each address gets nearly all that
// it asks for, but together they are refused more than a hundred times in ten minutes.
func TestPagesThatAreNotForEverybody(t *testing.T) {
	modeltest.Simulation(t)
	for name, c := range map[string]struct {
		folder string
		status int
	}{
		"not for them": {"/projects/", 403},
		"old links":    {"/", 404},
	} {
		n := 0
		for seed := range uint64(4) {
			r := rand.New(rand.NewPCG(seed, 11)) // #nosec G404 -- the same each time
			all := lookUps(r, "10.1", c.folder, 40, 5, 20*time.Second, .04)
			for i := range all {
				if all[i].status == 404 {
					all[i].status = c.status
				}
			}
			n += len(heldForLookUps(t, all))
		}
		if n > 2 { // by chance
			t.Errorf("%s: %d of 160 addresses were held", name, n)
		}
	}
}

// Whoever scans a site from twenty addresses is held, also with some good requests
// for each bad one, and also among people with the same browser, who are left alone.
func TestScannerWithGoodRequests(t *testing.T) {
	modeltest.Simulation(t)
	for _, crowd := range []bool{false, true} {
		for good := range 6 {
			r := rand.New(rand.NewPCG(uint64(good), 12)) // #nosec G404 -- the same each time
			var all []form
			for i := range 400 {
				at, ip := time.Duration(i)*time.Second, fmt.Sprint("10.2.0.", 1+i%20)
				for g := range good {
					all = append(all, form{at - time.Duration(1+g)*50*time.Millisecond, ip, "/shop/" + kitchen[r.IntN(24)] + "-" + kitchen[r.IntN(24)], 200})
				}
				all = append(all, form{at, ip, "/" + kitchen[r.IntN(24)] + "-" + kitchen[r.IntN(24)] + "-" + kitchen[r.IntN(24)], 404})
			}
			if crowd {
				all = append(all, lookUps(r, "10.1", "/", 40, 1, 5*time.Second, .02)...)
			}
			caught, people := 0, 0
			for ip := range heldForLookUps(t, all) {
				if ip[:4] == "10.2" {
					caught++
				} else {
					people++
				}
			}
			if caught < 19 || people > 2 {
				t.Errorf("%d good requests for each bad one, others with the browser %t: %d of 20 addresses held, and %d others", good, crowd, caught, people)
			}
		}
	}
}

func TestMostlyAccepted(t *testing.T) {
	type ask struct {
		ip, path  string
		status, n int
	}
	for name, c := range map[string]struct {
		before []ask
		want   bool
	}{
		"nobody has asked for anything":   {nil, false},
		"seven good requests":             {[]ask{{"192.0.2.1", "/a", 200, 7}}, false},
		"eight":                           {[]ask{{"192.0.2.1", "/a", 200, 8}}, true},
		"eight redirects":                 {[]ask{{"192.0.2.1", "/a", 302, 8}}, true},
		"eight errors":                    {[]ask{{"192.0.2.1", "/a", 500, 8}}, false},
		"eight pictures":                  {[]ask{{"192.0.2.1", "/a.png", 200, 8}}, false},
		"one in eight refused":            {[]ask{{"192.0.2.1", "/x", 403, 1}, {"192.0.2.1", "/a", 200, 7}}, true},
		"one in four":                     {[]ask{{"192.0.2.1", "/a", 200, 24}, {"192.0.2.1", "/x", 403, 8}}, false},
		"one in four, but wrong forms":    {[]ask{{"192.0.2.1", "/form", 201, 16}, {"192.0.2.1", "/form", 422, 8}, {"192.0.2.1", "/a", 200, 8}}, true},
		"wrong forms and nothing else":    {[]ask{{"192.0.2.1", "/form", 201, 4}, {"192.0.2.1", "/form", 422, 20}}, false},
		"one in four, and forbidden":      {[]ask{{"192.0.2.1", "/form", 201, 16}, {"192.0.2.1", "/form", 403, 8}, {"192.0.2.1", "/a", 200, 8}}, false},
		"three in a row after many":       {[]ask{{"192.0.2.1", "/a", 200, 40}, {"192.0.2.1", "/x", 403, 3}}, true},
		"one in four, with a trick":       {[]ask{{"192.0.2.1", "/form", 201, 16}, {"192.0.2.1", "/form%", 422, 8}, {"192.0.2.1", "/a", 200, 8}}, false},
		"long ago":                        {[]ask{{"192.0.2.1", "/x", 403, 30}, {"192.0.2.1", "/a", 200, 90}}, true},
		"eight wrong passwords":           {[]ask{{"192.0.2.1", "/a", 200, 8}, {"192.0.2.1", "/login", 200, 8}}, false},
		"eight answers of Bindii":         {[]ask{{"192.0.2.1", "/bindii", 200, 8}}, false},
		"eight expired sessions":          {[]ask{{"192.0.2.1", "/a", 401, 8}}, false},
		"a form checked meanwhile":        {[]ask{{"192.0.2.1", "/draft", 422, 20}, {"192.0.2.1", "/a", 200, 12}}, true},
		"others with the browser":         {[]ask{{"192.0.2.2", "/a", 200, 30}}, true},
		"others are refused":              {[]ask{{"192.0.2.2", "/a", 200, 8}, {"192.0.2.3", "/x", 403, 8}}, false},
		"others, but refused once itself": {[]ask{{"192.0.2.2", "/a", 200, 30}, {"192.0.2.1", "/x", 403, 1}}, false},
		"others, but refused often":       {[]ask{{"192.0.2.2", "/a", 200, 30}, {"192.0.2.1", "/x", 403, 9}}, false},
	} {
		e := engineWith(t, mustParse(t, "name: t/most\ntype: trigger\nversion: 1\nfilter: \"evt.MostlyAccepted && evt.Path == '/now'\"\ndecision: {action: log}\n"))
		at := time.Duration(0)
		send := func(ip, path string, status int) bool {
			trick := path == "/form%"
			x := ev(ip, at, strings.TrimSuffix(path, "%"), status)
			if trick {
				x.Encoding |= scoring.EncDouble
			}
			x.Client.CorrelationKey, x.IsAsset, x.ByBindii = "k", path == "/a.png", path == "/bindii"
			if path == "/draft" {
				body := []byte(`{"text":"` + strings.Repeat("x", 1+int(at/time.Second)) + `"}`)
				x.Method, x.ContentType = "POST", "application/json"
				x.SetText(path, "", body)
				x.SearchGuess("", body, false)
			}
			if path == "/login" { // the form again
				body := []byte(fmt.Sprintf("user=ann&password=guess%d", at))
				x.Method, x.ContentType = "POST", "application/x-www-form-urlencoded"
				x.SetText(path, "", body)
				x.SetStatus(status)
				x.SearchGuess("", body, false)
				x.SetAnswer("text/html", "")
			}
			at += time.Second
			return len(run(e, x)) > 0
		}
		for _, a := range c.before {
			for range a.n {
				send(a.ip, a.path, a.status)
			}
		}
		if got := send("192.0.2.1", "/now", 404); got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}
