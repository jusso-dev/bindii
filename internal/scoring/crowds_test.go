package scoring

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

func TestCrowds(t *testing.T) {
	c := NewCrowds()
	ask := func(ip string, endpoint uint64, status int, rejected bool) bool {
		ev := Event{Client: client(ip, "a browser"), Status: status}
		return c.Note(&ev, endpoint, rejected)
	}
	for i := range 3 {
		if ask(fmt.Sprintf("198.51.100.%d", i+1), 1, 200, false) {
			t.Errorf("%d others are a crowd", i)
		}
	}
	if !ask("203.0.113.1", 1, 401, true) {
		t.Error("three others who get on well are no crowd")
	}
	if ask("203.0.113.1", 2, 401, true) {
		t.Error("they are one where they have not been")
	}
	other := Event{Client: client("203.0.113.1", "another browser"), Status: 401}
	if c.Note(&other, 1, true) {
		t.Error("they are one for those with another browser")
	}
	// One at a time, more come who do not get on. Those of a /64 are one.
	for i := range 40 {
		ask(fmt.Sprintf("2001:470:1:1::%x", i+1), 1, 401, true)
	}
	if !ask("203.0.113.2", 1, 401, true) {
		t.Error("one IPv6 host outnumbers three others")
	}
	for i := range 3 {
		ask(fmt.Sprintf("203.0.113.%d", i+10), 1, 401, true)
	}
	if ask("203.0.113.3", 1, 401, true) {
		t.Error("most others do not get on, and it is a crowd")
	}
	// An answer that says nothing about the request, or that Bindii gave, does not
	// make an address one that gets on well.
	for i := range 8 {
		ask(fmt.Sprintf("192.0.2.%d", i+1), 3, 401, true)
		ask(fmt.Sprintf("192.0.2.%d", i+1), 3, 429, false)
		ev := Event{Client: client(fmt.Sprintf("192.0.2.%d", i+1), "a browser"), Status: 200, ByBindii: true} // the tarpit
		c.Note(&ev, 3, false)
	}
	if ask("203.0.113.1", 3, 401, true) {
		t.Error("those who are held make a crowd")
	}
	// Only the latest count.
	for i := range 100 {
		ask(fmt.Sprintf("192.0.2.%d", i+1), 5, 200, false)
	}
	for i := range 12 {
		ask(fmt.Sprintf("203.0.113.%d", i+1), 5, 401, true)
	}
	if ask("203.0.113.99", 5, 401, true) {
		t.Error("those who were there long ago make a crowd")
	}
	// An office where somebody has just mistyped something still gets on well.
	for i := range 3 {
		for _, rejected := range []bool{false, false, true} {
			ask(fmt.Sprintf("192.0.2.%d", i+1), 4, 200, rejected)
		}
	}
	if !ask("203.0.113.1", 4, 401, true) {
		t.Error("three offices are no crowd")
	}
	for range 2 {
		ask("192.0.2.1", 4, 401, true)
	}
	if ask("203.0.113.1", 4, 401, true) {
		t.Error("an address where most is refused gets on well")
	}
	for i := range uint64(5 * maxCrowds) {
		ask("192.0.2.1", i, 200, false)
	}
	if n := len(c.cur) + len(c.old); n > 2*maxCrowds {
		t.Errorf("%d remembered", n)
	}
}

// Twenty offices of twenty people sign in within five minutes, all with the
// browser of the same company. Every fourth of them mistypes the password.
func TestOfficesWithOneBrowserStayLow(t *testing.T) {
	type step struct {
		at     time.Duration
		office int
		method string
		path   string
		body   string
		status int
	}
	r := rand.New(rand.NewPCG(3, 3)) // #nosec G404 -- the same each time
	var all []step
	for p := range 400 {
		at := time.Duration(r.Int64N(int64(5 * time.Minute)))
		get := func(path string) {
			all = append(all, step{at, p % 20, "GET", path, "", 200})
			at += time.Duration(r.Int64N(int64(50 * time.Millisecond)))
		}
		get("/login")
		for i, wrong := 0, []int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 2, 4}[r.IntN(20)]; i <= wrong; i++ {
			at += 4*time.Second + time.Duration(r.Int64N(int64(6*time.Second)))
			status := 401
			if i == wrong {
				status = 303
			}
			all = append(all, step{at, p % 20, "POST", "/login", fmt.Sprintf("user=user%d&password=pass-%d-%d", p, p*7919%1000, i), status})
		}
		for range 10 {
			get([]string{"/", "/orders", "/orders/new", "/customers", "/invoices", "/stock", "/calendar", "/reports"}[r.IntN(8)])
			at += 15*time.Second + time.Duration(r.Int64N(int64(30*time.Second)))
		}
	}
	slices.SortStableFunc(all, func(a, b step) int { return int(a.at - b.at) })
	s, highest := newSim(t), Result{}
	for _, x := range all {
		ev := req(client(fmt.Sprintf("10.%d.0.1", x.office), "the browser of a company"), x.method, x.path, "", x.body, x.status)
		if x.method == "POST" {
			ev.ContentType = "application/x-www-form-urlencoded"
		}
		s.now = t0.Add(x.at)
		if got := s.step(ev, 0); got.Score > highest.Score {
			highest = got
		}
	}
	if highest.Score >= 30 { // a challenge takes 40
		t.Errorf("%v for %+v", highest.Score, highest.Reasons)
	}
}
