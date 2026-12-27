package scenario

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

func TestEndpoint(t *testing.T) {
	s := newSigStore(10)
	of := func(method, rawPath string) uint64 {
		x := &scoring.Event{Method: method}
		x.SetText(rawPath, "", nil)
		return s.endpoint(x)
	}
	for _, same := range [][]string{
		{"/items/7", "/items/8", "/items/8'", "/items/%3Cscript%3Ealert(1)%3C/script%3E", "/items/9%20OR%201=1/x"},
		{"/download/..%252f..%252fetc%252fpasswd", "/download/%2525", "/download/$(id)"},
		{"/users/12/posts", "/users/0b9f4a1e-0000-4000-8000-1234567890ab/posts"},
	} {
		for _, p := range same[1:] {
			if of("GET", p) != of("GET", same[0]) {
				t.Errorf("%s and %s are different endpoints", p, same[0])
			}
		}
	}
	seen := map[uint64]string{}
	for _, p := range []string{"/", "/api", "/api/me", "/api/teams", "/api/users/@me", "/v1/items:get", "/v1/items:list", "/users/12/posts",
		"/users/12/likes", "/users/12", "/wiki/%E6%9D%B1%E4%BA%AC", "/wiki/%E5%A4%A7%E9%98%AA", "/odata/Items(5)"} {
		if o, ok := seen[of("GET", p)]; ok {
			t.Errorf("%s and %s are one endpoint", p, o)
		}
		seen[of("GET", p)] = p
	}
	if of("POST", "/api") == of("OPTIONS", "/api") {
		t.Error("a request and its preflight are one endpoint")
	}
}

// A payload has changed if it differs from the last one for that endpoint,
// whatever was requested in between.
func TestPayloadChangedIsPerEndpoint(t *testing.T) {
	e := engineWith(t, mustParse(t, "name: t/c\ntype: trigger\nversion: 1\nfilter: 'evt.PayloadChanged'\ndecision: {action: log}\n"))
	i := 0
	changed := func(rawPath, body string) bool {
		x := ev("192.0.2.11", time.Duration(i)*time.Second, "/", 400)
		i++
		x.Method = "POST"
		x.SetText(rawPath, "", []byte(body))
		return len(e.Process(x, 0)) == 1
	}
	for n := range maxEndpoints {
		if p := fmt.Sprintf("/api/part-%c", 'a'+n); changed(p, "") {
			t.Fatalf("the first request to %s counted as a change", p)
		}
	}
	steps := []struct {
		path, body string
		want       bool
	}{
		{"/api/part-b", `{"q":"' OR 1=1"}`, true}, // the endpoints in between make no difference
		{"/api/part-c", "", false},
		{"/api/part-b", `{"q":"' OR 1=1"}`, false},
		{"/api/part-b", `{"x":"<script>"}`, true},
		{"/items/5", "", false}, // the oldest endpoint, part-a, is forgotten
		{"/items/6", "", false}, // another id is no other payload
		{"/items/6'--", "", true},
		{"/items/%22%3E%3Csvg/onload=x%3E", "", true},
		{"/api/part-a", `{"q":1}`, false},
	}
	for _, s := range steps {
		if got := changed(s.path, s.body); got != s.want {
			t.Errorf("%s %s: changed %t, want %t", s.path, s.body, got, s.want)
		}
	}
}

// Where most is accepted, the odd rejection is no more than a mistake in a form.
func TestOftenAccepted(t *testing.T) {
	for name, c := range map[string]struct{ statuses, want string }{ // as below
		"not enough yet": {"aaaaaaa", "......."},
		"all":            {"aaaaaaaaaaaa", "........xxxx"},
		"one in three":   {"aaraaraaraaraara", "........xxxxxxxx"},
		"every other":    {"arararararararar", "................"},
		"none":           {"rrrrrrrrrrrr", "............"},
	} {
		e := engineWith(t, mustParse(t, "name: t/o\ntype: trigger\nversion: 1\nfilter: 'evt.OftenAccepted'\ndecision: {action: log}\n"))
		got := ""
		for i, s := range c.statuses {
			x := ev("192.0.2.12", time.Duration(i)*time.Second, "/", map[rune]int{'r': 422, 'a': 200}[s])
			x.SetText("/api/orders", "", nil)
			got += map[bool]string{true: "x", false: "."}[len(e.Process(x, 0)) == 1]
		}
		if got != c.want {
			t.Errorf("%s: %s holds for %s, want %s", name, c.statuses, got, c.want)
		}
	}
}

// What is next to other things is looked up like them, but it is not the same
// endpoint: that others take anything says nothing about a form.
func TestOftenAcceptedInAFolder(t *testing.T) {
	for name, c := range map[string]struct {
		path   string
		status int
		want   bool
	}{
		"an unknown code":         {"/api/items/ab-9", 404, true},
		"a form":                  {"/api/items/import", 422, false},
		"elsewhere":               {"/api/users/ab-9", 404, false},
		"further down":            {"/api/items/ab-1/stock", 404, false},
		"further up":              {"/api/other", 404, false},
		"with another method":     {"/api/items/ab-9", 404, false},
		"known, and now it isn't": {"/api/items/a", 404, true},
	} {
		e := engineWith(t, mustParse(t, "name: t/o\ntype: trigger\nversion: 1\nfilter: 'evt.OftenAccepted && evt.Status >= 400'\ndecision: {action: log}\n"))
		for i := range 10 {
			x := ev("192.0.2.12", time.Duration(i)*time.Second, "/", 200)
			x.SetText(fmt.Sprintf("/api/items/%c", 'a'+i), "", nil)
			e.Process(x, 0)
		}
		x := ev("192.0.2.12", time.Minute, "/", c.status)
		if x.SetText(c.path, "", nil); name == "with another method" {
			x.Method = "DELETE"
		}
		if got := len(e.Process(x, 0)) == 1; got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// Sixteen folders are remembered, those that were used last, and only for what the
// application has answered.
func TestFoldersThatAreForgotten(t *testing.T) {
	e := &sigEntry{}
	for range 10 {
		e.lookUp(1, false)
	}
	for i := range uint64(maxEndpoints - 1) {
		e.lookUp(10+i, false)
	}
	if !e.lookUp(1, false) {
		t.Error("a folder that was used is forgotten")
	}
	for i := range uint64(maxEndpoints - 1) {
		e.lookUp(100+i, false)
	}
	if !e.lookUp(1, false) {
		t.Error("the folder that was used last is forgotten first")
	}
	for i := range uint64(maxEndpoints) {
		e.lookUp(200+i, false)
	}
	if e.lookUp(1, false) || len(e.folders) != maxEndpoints {
		t.Errorf("%d folders", len(e.folders))
	}

	en := engineWith(t, mustParse(t, "name: t/o\ntype: trigger\nversion: 1\nfilter: 'evt.OftenAccepted && evt.Status == 404'\ndecision: {action: log}\n"))
	for i := range 30 { // it has none of them, and Bindii answers the rest
		x := ev("192.0.2.12", time.Duration(i)*time.Second, "/", 404)
		x.SetText(fmt.Sprintf("/api/items/x%c", 'a'+i%26), "", nil)
		if x.ByBindii = i%10 != 9; x.ByBindii {
			x.SetStatus(200)
		}
		if len(en.Process(x, 0)) > 0 {
			t.Error("what Bindii answered is taken for what the application has")
		}
	}
}

// Rejections count per endpoint, and only if they are frequent.
func TestOftenRejected(t *testing.T) {
	for name, c := range map[string]struct {
		statuses string // of requests to one endpoint: r is rejected, a accepted
		want     string // for which of them the field holds
	}{
		"all":              {"rrrrr", "..xxx"},
		"every other one":  {"rararararararara", "...x.xxxxxxxxxxx"},
		"one in ten":       {"aaaaaaaaaraaaaaaaaaraaaaaaaaar", ".............................."},
		"two in a row":     {"arraaaaaaaaa", "...x........"},
		"two after others": {"aaaarraaaaaa", "............"}, // most is accepted
		"three of seven":   {"aaaarrraaaaa", ".......xx..."},
		"from now on":      {"aaaaaaaaaaaaaaaaaaaarrrrrrrrrr", "............................xx"},
		"recovers":         {"rrrraaaaaaaa", "..xxxxxx...."},
		"sign-in required": {"uuuuuuuu", "........"},
	} {
		e := engineWith(t, mustParse(t, "name: t/o\ntype: trigger\nversion: 1\nfilter: 'evt.OftenRejected'\ndecision: {action: log}\n"))
		got := ""
		for i, s := range c.statuses {
			x := ev("192.0.2.12", time.Duration(i)*time.Second, "/", map[rune]int{'r': 400, 'a': 200, 'u': 401}[s])
			x.SetText("/api/cells", "", nil)
			holds := len(e.Process(x, 0)) == 1
			got += map[bool]string{true: "x", false: "."}[holds]
			other := ev("192.0.2.12", time.Duration(i)*time.Second, "/", 400) // rejected elsewhere
			other.SetText(fmt.Sprintf("/api/other-%c", 'a'+i%4), "", nil)
			e.Process(other, 0)
		}
		if got != c.want {
			t.Errorf("%s: %s holds for %s, want %s", name, c.statuses, got, c.want)
		}
	}
}

// What somebody types says nothing about how they fare, and the first of a form,
// which counted, does not any more when it goes on.
func TestDraftsAreLeftOutOfTheShares(t *testing.T) {
	x, e := ev("192.0.2.12", 0, "/api/orders", 422), &sigEntry{}
	e.seen(x, 1, true, scoring.Draft{})
	if e.last[0].rejected == 0 || e.last[0].longer == 0 {
		t.Fatalf("the first does not count: %+v", e.last[0])
	}
	e.seen(x, 1, true, scoring.Draft{GoesOn: true, Typed: true, Second: true})
	for range 5 {
		e.seen(x, 1, true, scoring.Draft{GoesOn: true, Typed: true})
	}
	if e.last[0].rejected != 0 || e.last[0].longer != 0 || e.last[0].n != 1 {
		t.Errorf("after the form: %+v", e.last[0])
	}

	en := engineWith(t, mustParse(t, "name: t/o\ntype: trigger\nversion: 1\nfilter: 'evt.OftenAccepted && evt.Status == 404'\ndecision: {action: log}\n"))
	send := func(second int, path, body string, status int) bool {
		x := ev("192.0.2.12", time.Duration(second)*time.Second, path, status)
		x.Method, x.ContentType = "POST", "application/json"
		x.SetText(path, "", []byte(body))
		x.SearchGuess("", []byte(body), false)
		return len(en.Process(x, 0)) > 0
	}
	for i := range 12 {
		send(i, fmt.Sprintf("/api/items/%c", 'a'+i), "{}", 200)
	}
	for i := range 20 {
		send(20+i, "/api/items/check", `{"name":"`+strings.Repeat("x", 1+i)+`"}`, 422)
	}
	if !send(50, "/api/items/unknown", "{}", 404) {
		t.Error("a form next to them makes one unknown item count")
	}
}
