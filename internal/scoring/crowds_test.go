package scoring

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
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
			ev.SearchGuess("", []byte(x.body), false)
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
	ev.SearchGuess("", []byte(body), false)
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
	if a, b := s.mistypes(school, "ben", "wrong4"); a || b {
		t.Errorf("five in a row of the same pupil: %t %t", a, b)
	}
	if _, b := s.mistypes("203.0.113.77", "ben", "wrong5"); b {
		t.Error("the same pupil from another address")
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
	if ev := s.event(school, "user=ben&password=wrong&action=other", 401, ""); s.c.SameAddress(ev, 1, true) || s.c.SameBrowser(ev, 1, true) {
		t.Error("they are a crowd for another request")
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

// What applications read in different ways is not known, however alike it looks.
func TestSignInsThatNobodyCanCompare(t *testing.T) {
	const part = "--b\r\nContent-Disposition: form-data; name=%q\r\n%s\r\n%s\r\n"
	for name, c := range map[string]struct{ contentType, query, body string }{ // with a user and a password
		"a semicolon in the query":     {"application/x-www-form-urlencoded", "a=1;b=2", "user=%s&password=%s"},
		"parts in another encoding":    {"multipart/form-data; boundary=b", "", fmt.Sprintf(part+part+"--b--\r\n", "user", "Content-Transfer-Encoding: quoted-printable\r\n", "%s", "password", "", "%s")},
		"a charset that nobody knows":  {"application/x-www-form-urlencoded; charset=x-own", "", "user=%s&password=%s"},
		"(but this is known)":          {"application/x-www-form-urlencoded; charset=utf-8", "a=1", "user=%s&password=%s"},
		"(and so are parts of a form)": {"multipart/form-data; boundary=b", "", fmt.Sprintf(part+part+"--b--\r\n", "user", "", "%s", "password", "", "%s")},
	} {
		crowds := NewCrowds()
		ask := func(user, password string, status int) bool {
			body := []byte(fmt.Sprintf(c.body, user, password))
			ev := Event{Client: client("192.0.2.1", "a browser"), Method: "POST", Time: t0, ContentType: MediaType(c.contentType)}
			ev.SetHeaders(http.Header{"Content-Type": {c.contentType}})
			ev.SetText("/login", c.query, body)
			ev.SetStatus(status)
			ev.SetAnswer("text/html", "/start")
			ev.SearchGuess(c.query, body, false)
			return crowds.SameAddress(&ev, 1, status == 401)
		}
		for i := range 6 {
			ask(fmt.Sprint("user", i), fmt.Sprint("secret-of-", i), 303)
		}
		if got, want := ask("ann", "wrong", 401), name[0] == '('; got != want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// Forms to sign in have tokens, ids and times under many names. They are new for
// each page or each browser, and say nothing about who signs in.
func TestFormsToSignInWithTokens(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 9)) // #nosec G404 -- the same each time
	hex := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "0123456789abcdef"[r.IntN(16)]
		}
		return string(b)
	}
	letters := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[r.IntN(62)]
		}
		return string(b)
	}
	for name, c := range map[string]struct {
		more func() string
		want bool
	}{
		"nothing":           {func() string { return "" }, true},
		"csrf_token":        {func() string { return "&csrf_token=" + letters(32) }, true},
		"_token":            {func() string { return "&_token=" + letters(40) }, true},
		"an id of the form": {func() string { return "&form_build_id=form-" + letters(43) }, true},
		"an id of the browser": {func() string {
			return "&device=" + hex(8) + "-" + hex(4) + "-4" + hex(3) + "-a" + hex(3) + "-" + hex(12)
		}, true},
		"a time":          {func() string { return fmt.Sprint("&loaded=", 1_800_000_000_000+r.Int64N(1_000_000)) }, true},
		"what they chose": {func() string { return fmt.Sprint("&room=", r.IntN(100)) }, false}, // hardly two are alike
	} {
		s, n := &tries{c: NewCrowds()}, 0
		for i := range 60 {
			user := fmt.Sprint("user", i)
			ev := s.event("192.0.2.1", "user="+user+"&password=secret-of-"+user+c.more(), 303, "/start")
			s.c.SameAddress(ev, 1, false)
			if i%4 == 3 {
				ev = s.event("192.0.2.1", "user=other"+user+"&password=wrong"+c.more(), 401, "")
				if s.c.SameAddress(ev, 1, true) {
					n++
				}
			}
		}
		if got := n >= 10; got != c.want {
			t.Errorf("%s: %d of 15 are mistakes", name, n)
		}
	}
}

// People who sign in at one site are no crowd for another.
func TestCrowdsOfOneSite(t *testing.T) {
	s := &tries{c: NewCrowds()}
	at := func(host, user, password string, status int) *Event {
		body := "user=" + user + "&password=" + password
		ev := s.event("192.0.2.1", body, status, "/start")
		ev.Host = host
		ev.SearchGuess("", []byte(body), false)
		return ev
	}
	for i := range 10 {
		s.c.SameAddress(at("one.example", fmt.Sprint("user", i), fmt.Sprint("secret", i), 303), 1, false)
	}
	if !s.c.SameAddress(at("one.example", "ann", "wrong", 401), 1, true) {
		t.Error("no crowd at all")
	}
	if s.c.SameAddress(at("two.example", "ann", "wrong", 401), 1, true) {
		t.Error("they are one for another site")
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
		"one account, written in other ways": func(s *tries, i int) *Event {
			return s.event("192.0.2.1", fmt.Sprintf("user=me%s&password=%s", strings.Repeat("%0A", i), strings.Repeat("long", 18)+fmt.Sprint(i)), 303, "/start")
		},
		"another request at the same path": func(s *tries, i int) *Event {
			return s.event("192.0.2.1", fmt.Sprintf("action=postpass&user=user%d&password=wrong%d", i, i), 302, "/hello")
		},
		"one account after a lot of something else": func(s *tries, i int) *Event {
			body := fmt.Sprintf("user=user%d&password=wrong%d&pad=%s&user=me&password=mine-alone", i, i, strings.Repeat("x", 70<<10))
			ev := s.event("192.0.2.1", body[:64<<10], 303, "/start")
			ev.SearchGuess("", []byte(body[:64<<10]), true)
			return ev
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
	// The same, but the guess has all that the good requests had.
	for name, c := range map[string]struct {
		body, guess string // of a good request, with a number
		cut         bool
		unread      bool
	}{
		"other names of one account":   {"user=alias%d&password=mine-alone", "user=victim&password=guess", false, false},
		"more names than are read":     {"user1=a%[1]d&user2=b%[1]d&user3=c%[1]d&user4=d%[1]d&user5=e%[1]d&user=me&password=mine-%[1]d", "user1=a&user2=b&user3=c&user4=d&user5=e&user=victim&password=guess", false, false},
		"what comes later is not read": {"user=user%d&password=wrong%[1]d&pad=x", "user=victim&password=guess&pad=x", true, false},
		"nobody has read them":         {"user=user%d&password=wrong%[1]d", "user=victim&password=guess", false, true},
		"a made-up value before":       {"action=Zz12345678&action=postpass&user=junk%d&password=junk%[1]d", "action=Zz12345678&action=login&user=victim&password=guess", false, false},
		"a quote after the name":       {"action=postpass&user=junk%d&password=junk%[1]d", `action"=postpass&user=victim&password=guess`, false, false},
		"a comma after the value":      {"action=postpass&user=junk%d&password=junk%[1]d", "action=postpass,&user=victim&password=guess", false, false},
		"a comma at the end":           {"user=junk%d&password=junk%[1]d&action=postpass", "user=victim&password=guess&action=postpass,", false, false},
		"a quote after the password":   {"user=junk%d&password=junk%[1]d&action=postpass&x=1", `user=victim&password=guess&"action=postpass&x=1`, false, false},
		"a semicolon between fields":   {"user=junk%d;user=me&password=junk%[1]d;password=mine-alone", "user=x;user=victim&password=x;password=guess", false, false},
	} {
		s := &tries{c: NewCrowds()}
		ask := func(body string, status int, location string) *Event {
			ev := s.event("192.0.2.1", body, status, location)
			if ev.SearchGuess("", []byte(body), c.cut); c.unread {
				ev.like = 0
			}
			return ev
		}
		for i := range 40 {
			s.c.SameAddress(ask(fmt.Sprintf(c.body, i), 303, "/start"), 1, false)
		}
		if s.c.SameAddress(ask(c.guess, 401, ""), 1, true) {
			t.Errorf("%s: a crowd", name)
		}
	}
	// Two addresses with many accounts are no visitors for thirty that guess.
	s := &tries{c: NewCrowds()}
	for i := range 80 {
		s.getsIn(fmt.Sprint("192.0.2.", i%2), fmt.Sprint("mine", i))
	}
	for i := range 30 {
		if _, b := s.mistypes(fmt.Sprint("198.51.100.", i), fmt.Sprint("victim", i), "guess"); b && i > 2*maxMistakes+maxMistakes {
			t.Fatalf("guess %d is a mistake", i+1)
		}
	}
}

// Moodle sends whoever got in to its page to sign in once more. Others send
// whoever did not get in back to where they say they come from.
func TestMoodleTestsTheSession(t *testing.T) {
	for name, c := range map[string]struct {
		path, location, referer string
		want                    bool
	}{
		"Moodle":                       {"/login/index.php", "http://school.example/login/index.php?testsession=42", "http://school.example/login/index.php", true},
		"in a folder":                  {"/moodle/login/index.php", "/moodle/login/index.php?testsession=42", "", true},
		"wrong password":               {"/login/index.php", "/login/index.php", "", false},
		"back to where they come from": {"/login/index.php", "/login/index.php?testsession=1", "http://school.example/login/index.php?testsession=1", false},
		"another application":          {"/login", "/login?testsession=1", "", false},
		"back to what is no address":   {"/login/index.php", "http://school.example/%zz", "http://school.example/%zz", false},
		"something else as well":       {"/login/index.php", "/login/index.php?testsession=1&error=1", "", false},
	} {
		crowds := NewCrowds()
		ask := func(user string, status int, location string) *Event {
			body := []byte("username=" + user + "&password=secret-of-" + user)
			ev := Event{Client: client("192.0.2.1", "a browser"), Method: "POST", Time: t0}
			ev.SetHeaders(http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Referer": {c.referer}})
			ev.ContentType, ev.Path = "application/x-www-form-urlencoded", c.path
			ev.SetText(c.path, "", body)
			ev.SetStatus(status)
			ev.SetAnswer("text/html", location)
			ev.SearchGuess("", body, false)
			return &ev
		}
		for i := range 5 {
			crowds.SameAddress(ask(fmt.Sprint("pupil", i), 303, c.location), 1, false)
		}
		if got := crowds.SameAddress(ask("ann", 401, ""), 1, true); got != c.want {
			t.Errorf("%s: they got in: %t", name, got)
		}
	}
}

func TestCrowdsAreBounded(t *testing.T) {
	s := &tries{c: NewCrowds()}
	wrong := s.event("192.0.2.1", "user=ann&password=wrong", 401, "")
	for i := range uint64(3 * maxCrowds) {
		s.c.SameAddress(wrong, i, true)
	}
	if n := len(s.c.cur) + len(s.c.old); n > 2*maxCrowds {
		t.Errorf("%d places", n)
	}
	marks := func() (n int) {
		for _, all := range []map[place]*signIns{s.c.cur, s.c.old} {
			for _, x := range all {
				for _, y := range x {
					n += len(y.cur.n) + len(y.old.n)
				}
			}
		}
		return n
	}
	for i := range 100 {
		wrong.Client.IP = netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		for user := range uint32(3000) {
			wrong.credentials.users[0] = user + 1
			s.c.SameAddress(wrong, 1, true)
		}
	}
	if n := marks(); n > maxMarks+8 {
		t.Errorf("%d marks", n)
	}
	s.at = 3 * time.Minute // what was for a minute only is over
	for i := range 8 {
		s.getsIn("198.51.100.1", fmt.Sprint("early", i))
	}
	if a, _ := s.mistypes("198.51.100.1", "bob", "wrong"); !a {
		t.Error("nobody has made room for ten minutes")
	}
	s.at = 31 * time.Minute // everything is over
	s.getsIn("192.0.2.1", "ann")
	if n := marks(); n > 20 || len(s.c.cur)+len(s.c.old) > 2 {
		t.Errorf("%d marks at %d places are left", n, len(s.c.cur)+len(s.c.old))
	}
	for i := range 4 {
		s.getsIn("192.0.2.1", fmt.Sprint("user", i))
	}
	if a, _ := s.mistypes("192.0.2.1", "bob", "wrong"); !a {
		t.Error("there is no room after it has been full")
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
			ev.SearchGuess("", []byte(x.body), false)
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

// People who sign in have tokens of their own, made in many ways.
func TestSignInsWithTokens(t *testing.T) {
	const hex = "0123456789abcdef"
	for name, token := range map[string]func(i int) string{
		"nothing":          func(int) string { return "" },
		"hexadecimal":      func(i int) string { return fmt.Sprintf("%s%016x", hex, i*7919*104729) },
		"and a time":       func(i int) string { return fmt.Sprintf("%s%016x:%d", hex, i*7919*104729, 1766845000+i*13) },
		"and a number":     func(i int) string { return fmt.Sprintf("%s%016x:%d", hex, i*7919*104729, i%7) },
		"and a short one":  func(i int) string { return fmt.Sprintf("%s%016x:%x", hex, i*7919*104729, 40000+i*31) },
		"and another":      func(i int) string { return fmt.Sprintf("%s%016x/%s%016x", hex, i*7919*104729, hex, i*104729*31) },
		"with equal signs": func(i int) string { return fmt.Sprintf("%s%016x==", hex, i*7919*104729) },
	} {
		s := &tries{c: NewCrowds()}
		for i := range 12 {
			s.c.SameAddress(s.event("192.0.2.1", fmt.Sprintf("tok=%s&user=user%d&password=secret-of-%[2]d", token(i), i), 303, "/start"), 1, false)
		}
		if !s.c.SameAddress(s.event("192.0.2.1", fmt.Sprintf("tok=%s&user=ann&password=wrong", token(99)), 401, ""), 1, true) {
			t.Errorf("%s: a mistake counts", name)
		}
	}
}
