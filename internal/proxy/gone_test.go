package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

const goneShop = "http://shop.example"

// goneSite asks for pages at some time, and says whether a 404 is forgiven.
type goneSite struct {
	g     gonePages
	start time.Time
}

func (s *goneSite) ask(at time.Duration, ip, method, url string, status int, header ...string) bool {
	forgiven, _ := s.answer(at, ip, method, url, status, header...)
	return forgiven
}

// answer says as well whether the address had the page.
func (s *goneSite) answer(at time.Duration, ip, method, url string, status int, header ...string) (forgiven, had bool) {
	r := httptest.NewRequest(method, url, nil)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	rc := &RequestContext{Request: r, Route: "*/", Client: identity.Client{IP: netip.MustParseAddr(ip)}}
	return s.g.note(rc, status, s.start.Add(at))
}

func goneTea(i int) string   { return fmt.Sprintf("%s/tea/%c%c", goneShop, 'a'+i%26, 'a'+i/26) }
func gonePhone(i int) string { return fmt.Sprintf("198.18.%d.%d", i/250, 1+i%250) }
func goneLater(i int) string { return fmt.Sprintf("203.0.113.%d", 1+i) } // visitors who miss pages

func TestMissingPagesThatWereThere(t *testing.T) {
	const office, other = "203.0.113.50", "198.51.100.7"
	s := &goneSite{start: time.Now()}
	for i := range 60 {
		s.ask(0, office, "GET", goneTea(i), 200)
	}
	s.ask(0, office, "GET", goneShop+"/cached", 304)
	s.ask(0, office, "GET", goneShop+"/item?id=1", 200)
	s.ask(0, office, "POST", goneShop+"/order", 200)
	s.ask(0, office, "HEAD", goneShop+"/head", 200)
	s.ask(0, "2001:470:1:5::1", "GET", goneTea(0), 200)
	for name, c := range map[string]struct {
		ip, method, url string
		status          int
		header          []string
		want            bool
	}{
		"what the office had":              {office, "GET", goneTea(7), 404, nil, true},
		"what it had in its cache":         {office, "GET", goneShop + "/cached", 404, nil, true},
		"another address of the host":      {"2001:470:1:5::9", "GET", goneTea(0), 404, nil, true},
		"what only others had":             {other, "GET", goneTea(7), 404, nil, false}, // hidden from this one, perhaps
		"the same page of another site":    {office, "GET", "http://other.example/tea/ha", 404, nil, false},
		"what nobody had":                  {office, "GET", goneShop + "/backup", 404, nil, false},
		"another query":                    {office, "GET", goneShop + "/item?id=1'", 404, nil, false},
		"another method, with a body":      {office, "POST", goneShop + "/order", 404, nil, false},
		"what HEAD says is there":          {office, "GET", goneShop + "/head", 404, nil, false}, // some say so of everything
		"something tried out in a header":  {office, "GET", goneTea(7), 404, []string{"X-Name", "' or 1=1 --"}, false},
		"what is there, but not for these": {office, "GET", goneTea(7), 403, nil, false},
	} {
		if got := s.ask(time.Minute, c.ip, c.method, c.url, c.status, c.header...); got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// Phones ask for what is new to each of them. While the whole site is away, that
// says nothing either.
func TestSiteThatIsAway(t *testing.T) {
	for name, c := range map[string]struct {
		had, phones, pages int    // how many had each page, and how many miss how many
		stranger           bool   // none of these had any
		between            string // what is there meanwhile
		status             int
		after              time.Duration
		want               bool
	}{
		"away":                          {3, 3, 5, false, "", 0, time.Second, true},
		"hidden from all who miss them": {8, 8, 40, true, "", 0, time.Second, false},
		"pages that two had":            {2, 8, 40, false, "", 0, time.Second, false}, // the pages of two who may see more, perhaps
		"missing for two":               {8, 2, 40, false, "", 0, time.Second, false}, // one with two addresses?
		"four pages":                    {8, 8, 4, false, "", 0, time.Second, false},
		"another page works":            {8, 8, 5, false, goneShop + "/tea/zz", 200, time.Second, false},
		"one leads to the login":        {8, 8, 5, false, goneShop + "/account", 302, time.Second, false},
		"one is forbidden":              {8, 8, 5, false, goneShop + "/account", 403, time.Second, false},
		"another is missing":            {8, 8, 5, false, goneShop + "/tea/zz", 404, time.Second, true},
		"the gateway has nothing":       {8, 8, 5, false, goneShop + "/tea/zz", 502, time.Second, true},
		"a picture, of another server":  {8, 8, 5, false, goneShop + "/a.png", 200, time.Second, true},
		"another site of the route":     {8, 8, 5, false, "http://other.example/", 200, time.Second, false}, // any name leads there
		"nobody gets ready for so long": {8, 8, 5, false, "", 0, 11 * time.Minute, false},
	} {
		s := &goneSite{start: time.Now()}
		away := func(at time.Duration) (last bool) {
			for i := range max(c.pages, c.phones) {
				last = s.ask(at, goneLater(i%c.phones), "GET", goneTea(i%c.pages), 404)
			}
			return last
		}
		s.had(c.pages, c.had)
		if !c.stranger {
			s.ask(0, goneLater(0), "GET", goneTea(0), 200)
		}
		s.ask(time.Second, gonePhone(0), "GET", goneShop+"/", 200)
		if away(time.Minute) && !c.want && c.between == "" && c.after < awayFor {
			t.Errorf("%s: too early", name)
		}
		if c.between != "" {
			s.ask(time.Minute, gonePhone(0), "GET", c.between, c.status)
		}
		at := time.Minute + c.after
		for what, ask := range map[string]func() bool{
			"a page":     func() bool { return s.ask(at, "192.0.2.99", "GET", goneShop+"/new", 404) },
			"a purchase": func() bool { return s.ask(at, "192.0.2.99", "POST", goneShop+"/cart", 404) },
		} {
			if got := ask(); got != c.want {
				t.Errorf("%s, %s: %t", name, what, got)
			}
		}
		if s.ask(at, "192.0.2.99", "GET", goneShop+"/new", 404, "X-Name", "' or 1=1 --") {
			t.Errorf("%s: a try in a header is forgiven", name)
		}
		s.ask(at, gonePhone(0), "GET", goneTea(1), 200)
		if s.ask(at, "192.0.2.99", "GET", goneShop+"/new", 404) {
			t.Errorf("%s: forgiven after the site was back", name)
		}
		// The same pages, removed again, are no sign of anything.
		if away(at+time.Minute) || s.ask(at+time.Minute, "192.0.2.99", "GET", goneShop+"/new", 404) {
			t.Errorf("%s: the same pages did it twice", name)
		}
	}
}

// had lets so many addresses, of different kinds, have so many pages.
func (s *goneSite) had(pages, by int) {
	for h, n := 0, 0; n < by; h++ {
		if s.kindOf(gonePhone(h)) == uint64(n) {
			for i := range pages {
				s.ask(0, gonePhone(h), "GET", goneTea(i), 200)
			}
			n++
		}
	}
}

// goesAway has the whole site go away.
func (s *goneSite) goesAway(t *testing.T) {
	t.Helper()
	s.had(awayPages, 5)
	s.ask(0, goneLater(0), "GET", goneTea(0), 200)
	for i := range awayPages {
		s.ask(time.Minute, goneLater(i%awayHosts), "GET", goneTea(i), 404)
	}
	if !s.ask(time.Minute, goneLater(9), "GET", goneShop+"/new", 404) {
		t.Fatal("the site is not away")
	}
}

// If somebody manages to have a site taken for one that is away, a scan of it is
// held a little later, but it is held.
func TestFewPagesAreForgivenToEach(t *testing.T) {
	s, n := &goneSite{start: time.Now()}, 0
	s.goesAway(t)
	for i := range 100 {
		if s.ask(time.Minute, "192.0.2.7", "GET", fmt.Sprintf("%s/%d", goneShop, i), 404) {
			n++
		}
	}
	if n != awayEach {
		t.Errorf("%d of 100 pages", n)
	}
	if !s.ask(time.Minute, "192.0.2.8", "GET", goneShop+"/new", 404) {
		t.Error("nothing is left for others")
	}
	if !s.ask(time.Minute, goneLater(0), "GET", goneTea(0), 404) {
		t.Error("a page that the address had is not forgiven")
	}
}

// Whoever has the site come back and go away again gets no more pages for that.
func TestForgivenPagesAreNotRenewed(t *testing.T) {
	s, n := &goneSite{start: time.Now()}, 0
	for round := range 10 {
		at := time.Duration(round) * time.Second
		s.had(awayPages, 5)
		s.ask(at, goneLater(0), "GET", goneTea(0), 200)
		for i := range awayPages {
			s.ask(at, goneLater(i%awayHosts), "GET", goneTea(i), 404)
		}
		for i := range 14 {
			if s.ask(at, "192.0.2.7", "GET", fmt.Sprintf("%s/%d-%d", goneShop, round, i), 404) {
				n++
			}
		}
		s.ask(at, goneLater(0), "GET", goneShop+"/", 200)
	}
	if n != awayEach {
		t.Errorf("%d pages in ten rounds", n)
	}
	s.start = s.start.Add(awayFor + time.Minute)
	s.goesAway(t)
	if !s.ask(time.Minute, "192.0.2.7", "GET", goneShop+"/new", 404) {
		t.Error("nothing is forgiven the next time")
	}
}

// A visitor may send any name, and make up any query. Neither makes a site where
// nobody else is, nor many pages of one.
func TestNobodyHasASiteOfTheirOwn(t *testing.T) {
	for name, url := range map[string]string{"a name of their own": "http://mine.example/tea/%d", "a port": "http://shop.example:4711/tea/%d", "one page": goneShop + "/me?n=%d"} {
		s := &goneSite{start: time.Now()}
		for i := range 40 {
			for h := range 40 {
				s.ask(0, gonePhone(h), "GET", fmt.Sprintf(url, i), 200)
			}
		}
		for i := range 40 {
			s.ask(time.Minute, gonePhone(i%5), "GET", fmt.Sprintf(url, i), 404)
			if name != "one page" {
				s.ask(time.Minute, "192.0.2.50", "GET", goneShop+"/", 200) // somebody else is there
			}
		}
		if s.ask(time.Minute, "192.0.2.7", "GET", goneShop+"/backup", 404) {
			t.Errorf("%s: the site is taken for one that is away", name)
		}
	}
}

// A page that was missing for a while has to be there for several again before it
// can say anything.
func TestPagesHaveToComeBack(t *testing.T) {
	s := &goneSite{start: time.Now()}
	s.goesAway(t)
	s.ask(time.Minute, goneLater(0), "GET", goneShop+"/", 200)
	s.ask(time.Minute, goneLater(0), "GET", goneTea(0), 200) // it has this one again, and nobody else
	for i := range awayPages {
		s.ask(2*time.Minute, goneLater(i%awayHosts), "GET", goneTea(i), 404)
	}
	if s.ask(2*time.Minute, goneLater(9), "GET", goneShop+"/new", 404) {
		t.Error("the same pages did it twice")
	}
}

// Whoever can remove one page of their own cannot use it again and again to have
// pages that are hidden from them taken for a site that is away.
func TestOnePageCannotSayTwiceThatASiteIsAway(t *testing.T) {
	s := &goneSite{start: time.Now()}
	s.had(20, 5)
	s.ask(0, goneLater(0), "GET", goneTea(0), 200)
	round := func(at time.Duration, from int) bool {
		for i := range awayPages + 1 {
			s.ask(at, goneLater(1+i%3), "GET", goneTea(from+i), 404)
		}
		s.ask(at, goneLater(0), "GET", goneTea(0), 404)
		return s.ask(at, goneLater(5), "GET", goneShop+"/new", 404)
	}
	if !round(time.Minute, 1) {
		t.Fatal("the site is not away the first time")
	}
	s.ask(time.Minute, goneLater(0), "GET", goneShop+"/", 200)
	if round(2*time.Minute, 7) {
		t.Error("the same page said so twice")
	}
}

// An application that has lost its sessions answers with 401 what it has served to
// the same address a moment ago.
func TestPagesThatTheAddressHad(t *testing.T) {
	const office, page = "203.0.113.50", goneShop + "/orders"
	s := &goneSite{start: time.Now()}
	s.ask(0, office, "GET", page, 200)
	s.ask(0, office, "POST", goneShop+"/order", 200)
	for name, c := range map[string]struct {
		ip, method, url string
		status          int
		header          []string
		want            bool
	}{
		"401":                     {office, "GET", page, 401, nil, true},
		"403":                     {office, "GET", page, 403, nil, true},
		"404":                     {office, "GET", page, 404, nil, true},
		"500":                     {office, "GET", page, 500, nil, true},
		"it works":                {office, "GET", page, 200, nil, false}, // nobody has to know
		"for somebody else":       {"198.51.100.7", "GET", page, 401, nil, false},
		"with another query":      {office, "GET", page + "?id=1", 401, nil, false},
		"with something in it":    {office, "POST", goneShop + "/order", 401, nil, false},
		"with a try in a header":  {office, "GET", page, 401, []string{"X-Name", "' or 1=1 --"}, false},
		"a page that nobody knew": {office, "GET", goneShop + "/admin", 401, nil, false},
	} {
		if forgiven, had := s.answer(time.Second, c.ip, c.method, c.url, c.status, c.header...); had != c.want || forgiven != (c.want && c.status == 404) {
			t.Errorf("%s: had %t, forgiven %t", name, had, forgiven)
		}
	}
}

func TestScenariosKnowWhatAnAddressHad(t *testing.T) {
	var status atomic.Int64
	status.Store(200)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(int(status.Load())) }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.Enabled = false
	var got sync.Map
	srv, _ := startServerWith(t, cfg, func(s *Server) {
		s.Engine().AddObserver(ObserverFunc(func(rc *RequestContext) {
			if ev, ok := rc.Annotations[annotationEvent].(*scoring.Event); ok {
				got.Store(fmt.Sprint(ev.Client.IP, " ", ev.Status), [2]bool{ev.Had, ev.Rejected()})
			}
		}))
	})
	base := "http://" + srv.Addrs()[0].String()
	getAs(t, base, "/orders", "203.0.113.50", nil)
	for _, c := range []struct {
		ip            string
		status        int
		had, rejected bool
	}{
		{"203.0.113.50", 401, true, false}, {"203.0.113.50", 404, true, false}, {"203.0.113.50", 403, true, true},
		{"198.51.100.7", 401, false, false}, {"198.51.100.7", 404, false, true},
	} {
		status.Store(int64(c.status))
		getAs(t, base, "/orders", c.ip, nil)
		key := fmt.Sprint(c.ip, " ", c.status)
		waitFor(t, func() bool { _, ok := got.Load(key); return ok })
		if v, _ := got.Load(key); v != [2]bool{c.had, c.rejected} {
			t.Errorf("%s: had and rejected %v", key, v)
		}
	}
}

func (s *goneSite) kindOf(ip string) uint64 {
	s.ask(0, "192.0.2.1", "GET", goneShop+"/first", 200) // for the seed
	return s.g.hostHash(netip.MustParseAddr(ip)) % hostKinds
}

func TestGonePagesAreBounded(t *testing.T) {
	s := &goneSite{start: time.Now()}
	s.goesAway(t)
	for i := range awaySpent + 100 {
		s.ask(time.Minute, fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), "GET", goneShop+"/new", 404)
	}
	if n := len(s.g.sites["*/"].spent); n != awaySpent {
		t.Errorf("%d addresses", n)
	}
	for i := range 3 * maxGone {
		s.ask(0, gonePhone(0), "GET", fmt.Sprintf("%s/%d", goneShop, i), 200)
	}
	if n := len(s.g.own.cur) + len(s.g.own.old); n > 2*maxGone {
		t.Errorf("%d pages", n)
	}
	if n := len(s.g.had.cur) + len(s.g.had.old); n > 2*maxGone {
		t.Errorf("%d pages for all", n)
	}
}
