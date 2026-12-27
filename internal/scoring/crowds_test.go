package scoring

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// Offices sign in within five minutes, all with the browser of the same company.
// Every fourth of their people mistypes the password.
func TestOfficesWithOneBrowserStayLow(t *testing.T) {
	for name, offices := range map[string]int{"twenty of twenty people": 20, "forty of ten": 40, "forty-nine of eight": 49} {
		t.Run(name, func(t *testing.T) { t.Parallel(); officesStayLow(t, offices) })
	}
}

func officesStayLow(t *testing.T, offices int) {
	t.Helper()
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
			all = append(all, step{at, p % offices, "GET", path, "", 200})
			at += time.Duration(r.Int64N(int64(50 * time.Millisecond)))
		}
		get("/login")
		for i, wrong := 0, []int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 2, 4}[r.IntN(20)]; i <= wrong; i++ {
			at += 4*time.Second + time.Duration(r.Int64N(int64(6*time.Second)))
			status := 401
			if i == wrong {
				status = 303
			}
			all = append(all, step{at, p % offices, "POST", "/login", fmt.Sprintf("user=user%d&password=pass-%x-%d", p, p*7919, wrong-i), status})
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

// tries are attempts to sign in at some time.
type tries struct {
	c  *Crowds
	at time.Duration
}

func (s *tries) event(ip, body string, status int, location string) *Event {
	ev := req(client(ip, "a browser"), "POST", "/login", "", body, status)
	ev.Time, ev.ContentType = t0.Add(s.at), "application/x-www-form-urlencoded"
	ev.SetAnswer("text/html", location)
	return &ev
}

func (s *tries) getsIn(ip, user string) {
	ev := s.event(ip, "user="+user+"&password=secret-of-"+user, 303, "/start")
	s.c.SameAddress(ev, 1, false)
	s.c.SameBrowser(ev, 1, false)
}

func (s *tries) mistypes(ip, user, password string) (address, browser bool) {
	ev := s.event(ip, "user="+user+"&password="+password, 401, "")
	return s.c.SameAddress(ev, 1, true), s.c.SameBrowser(ev, 1, true)
}

func TestMistakesOfPeople(t *testing.T) {
	const school = "203.0.113.9"
	s := &tries{c: NewCrowds()}
	s.getsIn(school, "ann")
	s.getsIn(school, "bob")
	if a, b := s.mistypes(school, "cat", "wrong"); a || b {
		t.Error("two others are many")
	}
	for i := range 12 {
		s.getsIn(school, fmt.Sprint("pupil", i))
	}
	for i := range 4 {
		if a, b := s.mistypes(school, "ben", fmt.Sprint("wrong", i)); !a || !b {
			t.Errorf("mistake %d of a pupil: %t %t", i+1, a, b)
		}
	}
	if a, b := s.mistypes(school, "ben", "wrong4"); a || !b {
		t.Errorf("five in a row of the same pupil: %t, and with the browser %t", a, b)
	}
	s.getsIn(school, "ben")
	if a, _ := s.mistypes(school, "ben", "wrong again"); !a {
		t.Error("nobody may mistype anything after getting in")
	}
	if a, b := s.mistypes("203.0.113.10", "ben", "wrong"); a || !b {
		t.Errorf("elsewhere, with the same browser: %t %t", a, b)
	}
	if ev := s.event(school, "user=%2527+uN%2F**%2FiOn&password=wrong", 401, ""); s.c.SameBrowser(ev, 1, true) {
		t.Error("a trick is a mistake")
	}
	if ev := s.event(school, "user=ben&password=wrong", 401, ""); s.c.SameAddress(ev, 2, true) {
		t.Error("they are a crowd where they have not been")
	}
	if ev := s.event(school, "q=wrong", 422, ""); s.c.SameAddress(ev, 1, true) || s.c.SameBrowser(ev, 1, true) {
		t.Error("something else than a password is a mistake")
	}
	for i := range 20 {
		s.mistypes(school, fmt.Sprint("user", i), "wrong")
	}
	if a, b := s.mistypes(school, "ann", "wrong"); a || !b { // what one address does is no reason to doubt others
		t.Errorf("a list of names is a school: %t, and with the browser %t", a, b)
	}
	for i := range 20 {
		s.mistypes(fmt.Sprintf("198.51.100.%d", i+1), "ann", "wrong")
	}
	if _, b := s.mistypes(school, "ann", "wrong"); b {
		t.Error("twenty addresses without anybody who gets in are visitors")
	}
	s.at = 150 * time.Second // the list is over, but it was in the last ten minutes
	for i := range 8 {
		s.getsIn(school, fmt.Sprint("late", i))
	}
	if a, _ := s.mistypes(school, "ann", "wrong"); a {
		t.Error("the list is forgotten after a minute")
	}
	s.at = 25 * time.Minute
	for i := range 8 {
		s.getsIn(school, fmt.Sprint("next lesson", i))
	}
	if a, b := s.mistypes(school, "ann", "wrong"); !a || !b {
		t.Errorf("the lists are not forgotten after twenty minutes: %t %t", a, b)
	}
}

func TestMistakesOfAFewPeople(t *testing.T) {
	const office = "203.0.113.9"
	s := &tries{c: NewCrowds()}
	for i := range 3 {
		s.getsIn(office, fmt.Sprint("user", i))
	}
	for i := range 4 {
		if a, b := s.mistypes(office, "ann", fmt.Sprint("wrong", i)); !a || !b {
			t.Errorf("mistake %d of one of four: %t %t", i+1, a, b)
		}
	}
	s.at = 10*time.Minute + time.Second
	for i := range 3 {
		s.getsIn(office, fmt.Sprint("later", i))
	}
	s.getsIn(office, "ann")
	if a, _ := s.mistypes(office, "ann", "wrong again"); !a {
		t.Error("what was before somebody got in counts")
	}
	// A crowd was there a while ago, and only somebody who guesses is now.
	for i := range 80 {
		s.getsIn(office, fmt.Sprint("morning", i))
	}
	s.at += 5 * time.Minute
	for i := range 40 {
		if a, b := s.mistypes(fmt.Sprintf("198.51.100.%d", i+1), "ann", "wrong"); a || b {
			t.Fatalf("guess %d is a mistake because of a crowd that has gone: %t %t", i+1, a, b)
		}
	}
}

// Whoever guesses may have an account, or make it look as if somebody got in.
func TestCrowdsThatAreNone(t *testing.T) {
	for name, gets := range map[string]func(s *tries, i int) *Event{
		"one account": func(s *tries, i int) *Event {
			return s.event("192.0.2.1", "user=me&password=mine-alone", 303, "/start")
		},
		"one account, and other names": func(s *tries, i int) *Event {
			return s.event("192.0.2.1", fmt.Sprintf("username=me&user=other%d&password=mine-alone", i), 303, "/start")
		},
		"one account, and more after the password": func(s *tries, i int) *Event {
			return s.event("192.0.2.1", fmt.Sprintf("user=me&password=a-long-one-that-is-cut-off-%d", i), 303, "/start")
		},
		"one account, and other passwords": func(s *tries, i int) *Event {
			return s.event("192.0.2.1", fmt.Sprintf("user=me%%20%d&password=other%d&password=mine-alone", i, i), 303, "/start")
		},
		"more names than are looked at": func(s *tries, i int) *Event {
			var b strings.Builder
			for n := range 8 {
				fmt.Fprintf(&b, "user%d=x%dy%d&", n, n, i)
			}
			return s.event("192.0.2.1", b.String()+"username=me&password=mine-alone-"+fmt.Sprint(i), 303, "/start")
		},
		"the form again": func(s *tries, i int) *Event {
			return s.event("192.0.2.1", fmt.Sprintf("user=user%d&password=wrong%d", i, i), 200, "")
		},
		"sent back": func(s *tries, i int) *Event {
			return s.event("192.0.2.1", fmt.Sprintf("user=user%d&password=wrong%d", i, i), 302, "/login?error=1")
		},
		"answers of Bindii": func(s *tries, i int) *Event {
			ev := s.event("192.0.2.1", fmt.Sprintf("user=user%d&password=wrong%d", i, i), 303, "/start")
			ev.ByBindii = true
			return ev
		},
	} {
		s := &tries{c: NewCrowds()}
		for i := range 40 {
			ev := gets(s, i)
			s.c.SameAddress(ev, 1, false)
			s.c.SameBrowser(ev, 1, false)
		}
		if a, b := s.mistypes("192.0.2.1", "victim", "guess"); a || b {
			t.Errorf("%s: %t %t", name, a, b)
		}
	}
	// Moodle sends whoever got in to its page to sign in once more.
	s := &tries{c: NewCrowds()}
	for i := range 4 {
		s.c.SameAddress(s.event("192.0.2.1", fmt.Sprintf("user=pupil%d&password=secret%d", i, i), 303, "http://school.example/login?testsession=42"), 1, false)
	}
	if a, _ := s.mistypes("192.0.2.1", "ann", "wrong"); !a {
		t.Error("nobody got in to Moodle")
	}
}

func TestCrowdsAreBounded(t *testing.T) {
	s := &tries{c: NewCrowds()}
	for i := range uint64(3 * maxCrowds) {
		s.c.SameAddress(s.event("192.0.2.1", "user=ann&password=wrong", 401, ""), i, true)
	}
	if n := len(s.c.cur) + len(s.c.old); n > 2*maxCrowds {
		t.Errorf("%d places", n)
	}
	for i := range maxSeen {
		s.getsIn("192.0.2.2", fmt.Sprint("user", i))
	}
	for i := range maxSeen + 100 {
		s.mistypes("192.0.2.3", fmt.Sprint("user", i), "wrong")
	}
	for _, x := range s.c.cur {
		for _, y := range x {
			if n := len(y.cur.seen); n > maxSeen+8 {
				t.Errorf("%d names and passwords", n)
			}
			if n := len(y.cur.by); n > maxSeen {
				t.Errorf("%d users refused", n)
			}
		}
	}
}

// Three hundred pupils with the same browser sign in within five minutes and go on.
func TestSchoolStaysLow(t *testing.T) {
	type step struct {
		at     time.Duration
		pupil  int
		body   string
		path   string
		status int
	}
	r := rand.New(rand.NewPCG(5, 5)) // #nosec G404 -- the same each time
	var all []step
	for p := range 300 {
		at := time.Duration(r.Int64N(int64(5 * time.Minute)))
		for i, wrong := 0, []int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 2, 4}[r.IntN(20)]; i <= wrong; i++ {
			at += 4*time.Second + time.Duration(r.Int64N(int64(6*time.Second)))
			status := 401
			if i == wrong {
				status = 303
			}
			all = append(all, step{at, p, fmt.Sprintf("user=user%d&password=pass-%x-%d", p, p*7919, wrong-i), "/login", status})
		}
		for range 10 {
			all = append(all, step{at, p, "", []string{"/", "/lessons", "/lessons/today", "/marks", "/calendar", "/chat"}[r.IntN(6)], 200})
			at += 10*time.Second + time.Duration(r.Int64N(int64(30*time.Second)))
		}
	}
	slices.SortStableFunc(all, func(a, b step) int { return int(a.at - b.at) })
	s, highest := newSim(t), Result{}
	for _, x := range all {
		method := "GET"
		if x.body != "" {
			method = "POST"
		}
		ev := req(client("203.0.113.9", "the browser of a school"), method, x.path, "", x.body, x.status)
		if x.body != "" {
			ev.ContentType = "application/x-www-form-urlencoded"
			ev.SetAnswer("", "/start")
		}
		s.now = t0.Add(x.at)
		if got := s.step(ev, 0); got.Score > highest.Score {
			highest = got
		}
	}
	if highest.Score >= 25 { // a challenge takes 40
		t.Errorf("%v for %+v", highest.Score, highest.Reasons)
	}
}
