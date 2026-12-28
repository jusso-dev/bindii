package scenario

import (
	"fmt"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// Whoever goes through the numbers of objects, and is refused most of them, is
// noticed, but only logged. Programs that ask for many, and people who open
// lists, are not even that, as a rule.
func TestObjectEnumeration(t *testing.T) {
	modeltest.Simulation(t)
	type request struct {
		method, path, body string
		status             int
		after              time.Duration // since the one before
	}
	const fast, slow = 200 * time.Millisecond, 30 * time.Millisecond
	one := func(method, path string, status int, after time.Duration) []request {
		return []request{{method, path, "", status, after}}
	}
	for name, c := range map[string]struct {
		round func(i int) []request
		want  bool
	}{
		"invoices of others": {func(i int) []request { return one("GET", fmt.Sprintf("/api/invoices/%d", 1000+i), 403, fast) }, true},
		"in the query":       {func(i int) []request { return one("GET", fmt.Sprintf("/api/invoice?user_id=%d", 1000+i), 403, fast) }, true},
		"in JSON": {func(i int) []request {
			return []request{{"POST", "/api/invoice", fmt.Sprintf(`{"id":%d}`, 1000+i), 404, fast}}
		}, true},
		"every third is one's own": {func(i int) []request {
			return one("GET", fmt.Sprintf("/api/invoices/%d", 1000+i), map[bool]int{true: 200, false: 404}[i%3 == 0], fast)
		}, true},
		"files with a number": {func(i int) []request { return one("GET", fmt.Sprintf("/reports/%d.json", 1000+i), 404, fast) }, true},

		"a program that synchronises, one in five is gone": {func(i int) []request {
			return one("GET", fmt.Sprintf("/api/orders/%d", 1000+i), map[bool]int{true: 404, false: 200}[i%5 == 0], fast)
		}, false},
		"looks whether it is there, and creates it": {func(i int) []request {
			return append(one("GET", fmt.Sprintf("/api/customers?external_id=%d", 1000+i), 404, fast), request{"POST", "/api/customers", fmt.Sprintf(`{"external_id":%d}`, 1000+i), 201, slow})
		}, false},
		"the same with PUT": {func(i int) []request {
			return append(one("GET", fmt.Sprintf("/api/customers/%d", 1000+i), 404, fast), one("PUT", fmt.Sprintf("/api/customers/%d", 1000+i), 204, slow)...)
		}, false},
		"a list of fifty that are not one's own, opened now and then": {func(i int) (rs []request) {
			for j := range 50 {
				rs = append(rs, one("GET", fmt.Sprintf("/api/items/%d/history", 1000+50*i+j), 403, map[bool]time.Duration{true: 20 * time.Second, false: 5 * time.Millisecond}[j == 0])...)
			}
			return rs
		}, false},
		"a dashboard that asks for the same thirty again": {func(i int) []request {
			return one("GET", fmt.Sprintf("/api/sensors/%d", 1000+i%25), 404, fast)
		}, false},
		"a session that has expired":  {func(i int) []request { return one("GET", fmt.Sprintf("/api/orders/%d", 1000+i), 401, fast) }, false},
		"a map over the sea":          {func(i int) []request { return one("GET", fmt.Sprintf("/tiles/9/%d/%d", 300+i, 200+i/7), 404, fast) }, false},
		"a cache":                     {func(i int) []request { return one("GET", fmt.Sprintf("/cache/%064x", i*7919), 404, slow) }, false},
		"pages after the last":        {func(i int) []request { return one("GET", fmt.Sprintf("/news?page=%d", 100+i), 404, fast) }, false},
		"pictures that are gone":      {func(i int) []request { return one("GET", fmt.Sprintf("/avatars/%d.png", 1000+i), 404, fast) }, false},
		"somebody with old bookmarks": {func(i int) []request { return one("GET", fmt.Sprintf("/articles/%d", 1000+i), 404, 5*time.Second) }, false},
	} {
		e, now, first := bundled(t), time.Duration(0), 0
		for i, n := 0, 0; i < 150; i++ {
			for _, r := range c.round(i) {
				now += r.after
				n++
				x := ev("203.0.113.9", now, "/", 0)
				x.Method, x.ContentType, x.Took = r.method, asJSON, 20*time.Millisecond
				if r.after < 10*time.Millisecond {
					x.Took = time.Second // it waits for its turn
				}
				path, query := r.path, ""
				for j := range path {
					if path[j] == '?' {
						path, query = path[:j], path[j+1:]
						break
					}
				}
				x.SetText(path, query, []byte(r.body))
				x.SetStatus(r.status)
				for _, m := range run(e, x) {
					if m.Action != "log" && m.Scenario != "bindii/agentic-rapid-enumeration" { // which is for files
						t.Fatalf("%s: held by %s", name, m.Scenario)
					}
					if first == 0 {
						first = n
					}
				}
			}
		}
		if (first > 0) != c.want || first > 60 {
			t.Errorf("%s: held at request %d", name, first)
		}
	}
}
