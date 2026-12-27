package proxy

import (
	"fmt"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

const goneShop = "http://shop.example"

// goneSite asks for pages at some time, and says whether a 404 is forgiven.
type goneSite struct {
	g     gonePages
	start time.Time
}

func (s *goneSite) ask(at time.Duration, ip, method, url string, status int, header ...string) bool {
	r := httptest.NewRequest(method, url, nil)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	rc := &RequestContext{Request: r, Route: "*/", Client: identity.Client{IP: netip.MustParseAddr(ip)}}
	return s.g.note(rc, status, s.start.Add(at))
}

func goneTea(i int) string   { return fmt.Sprintf("%s/tea/%c%c", goneShop, 'a'+i%26, 'a'+i/26) }
func gonePhone(i int) string { return fmt.Sprintf("198.51.100.%d", 1+i) }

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
		"another site works":            {8, 8, 5, false, "http://other.example/", 200, time.Second, true},
		"nobody gets ready for so long": {8, 8, 5, false, "", 0, 11 * time.Minute, false},
	} {
		s := &goneSite{start: time.Now()}
		away := func(at time.Duration) (last bool) {
			for i := range max(c.pages, c.phones) {
				last = s.ask(at, gonePhone(100+i%c.phones), "GET", goneTea(i%c.pages), 404)
			}
			return last
		}
		for i := range c.pages {
			for h, n := 0, 0; n < c.had; h++ { // addresses of n kinds
				if k := s.kindOf(gonePhone(h)); k == uint64(n) {
					s.ask(0, gonePhone(h), "GET", goneTea(i), 200)
					n++
				}
			}
		}
		if !c.stranger {
			s.ask(0, gonePhone(100), "GET", goneTea(0), 200)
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

func (s *goneSite) kindOf(ip string) uint64 {
	s.ask(0, "192.0.2.1", "GET", goneShop+"/first", 200) // for the seed
	return s.g.hostHash(netip.MustParseAddr(ip)) % hostKinds
}

func TestGonePagesAreBounded(t *testing.T) {
	s := &goneSite{start: time.Now()}
	for site := range maxAway + 50 {
		url := fmt.Sprintf("http://s%d.example/", site)
		for h := range 20 {
			s.ask(0, gonePhone(h), "GET", url, 200)
		}
		s.ask(0, gonePhone(0), "GET", url, 404)
	}
	if n := len(s.g.sites); n != maxAway {
		t.Errorf("%d sites", n)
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
