package scenario

import (
	"fmt"
	"math/rand/v2"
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
}

// held runs them through the bundled scenarios, all with the same browser, and
// returns how many attempts each address had made when it was held.
func held(t *testing.T, all []signIn) map[string]int {
	t.Helper()
	sort.SliceStable(all, func(i, j int) bool { return all[i].at < all[j].at })
	e, n, out := bundled(t), map[string]int{}, map[string]int{}
	for _, s := range all {
		x := ev(s.ip, s.at, "/login", 401)
		if s.ok {
			x.Status = 303
		}
		x.Method, x.ContentType, x.Took = "POST", "application/x-www-form-urlencoded", 20*time.Millisecond
		x.Client.CorrelationKey = "the browser of all"
		x.SetText("/login", "", []byte("user="+s.user+"&password="+s.password))
		n[s.ip]++
		for _, m := range run(e, x) {
			if m.Action == "log" {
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
				all = append(all, signIn{fmt.Sprintf("%s.%d.%d", net, a/250, 1+a%250), user, kitchen[(a+p+i)%24] + kitchen[(a*7+i)%24], at, i == wrong})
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
		all = append(all, signIn{fmt.Sprintf("%s.0.%d", net, 1+i%addresses), kitchen[r.IntN(24)], kitchen[r.IntN(24)] + kitchen[r.IntN(24)] + fmt.Sprint(i), at, false})
	}
	return all
}

// Many visitors have the same browser. That some of them mistype their password
// is no sign that they are one, trying things out from many addresses.
func TestCrowdWithOneBrowser(t *testing.T) {
	for name, c := range map[string]struct {
		addresses, each int
		within          time.Duration
	}{
		"a busy site":                  {600, 1, 5 * time.Minute},
		"offices in the morning":       {20, 20, 5 * time.Minute},
		"a few offices":                {6, 30, 5 * time.Minute},
		"a site that is less busy":     {60, 1, 5 * time.Minute},
		"everybody after a relaunch":   {1000, 1, 2 * time.Minute},
		"the offices of one big group": {60, 40, 15 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range uint64(8) {
				all := people(rand.New(rand.NewPCG(seed, 1)), "10.1", c.addresses, c.each, c.within) // #nosec G404 -- the same each time
				if h := held(t, all); len(h) > 0 {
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
		x := ev(s.ip, s.at, "/login", 401)
		if s.ok {
			x.Status = 303
		}
		x.Method, x.ContentType, x.Took = "POST", "application/x-www-form-urlencoded", 20*time.Millisecond
		x.Client.CorrelationKey = "the browser of all"
		x.SetText("/login", "", []byte("user="+s.user+"&password="+s.password))
		for _, m := range run(e, x) {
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
