package scenario

import (
	"fmt"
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
