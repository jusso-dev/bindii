package scoring

import (
	"fmt"
	"testing"
	"time"
)

// Another number for a database to calculate with is another attempt. The number
// of a page, the time that a dashboard is about, or the key of an order is not.
func TestNumbersToCalculateWith(t *testing.T) {
	const js = "application/json"
	for name, c := range map[string]struct {
		contentType, path, query, body string
		path2, query2, body2           string
		want                           Change
	}{
		"in the query": {"", "/items", "id=1'+and+ascii(substring(pw,1,1))>64--+-", "", "", "id=1'+and+ascii(substring(pw,1,1))>96--+-", "", Different},
		"escaped":      {"", "/items", "id=1%27+and+ascii%28pw%29%3E64", "", "", "id=1%27+and+ascii%28pw%29%3E96", "", Different},
		"in JSON":      {js, "/items", "", `{"id":"1' and ascii(pw)>64"}`, "", "", `{"id":"1' and ascii(pw)>96"}`, Different},
		"in a form":    {asForm, "/items", "", "id=1'+and+ascii(pw)>64", "", "", "id=1'+and+ascii(pw)>96", Different},
		"in a part of a form": {"multipart/form-data", "/items", "", "--b\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n1' and ascii(pw)>64\r\n--b--", "", "",
			"--b\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n1' and ascii(pw)>96\r\n--b--", Different},
		"in the path":            {"", "/items/1'%20and%20ascii(pw)%3E64", "", "", "/items/1'%20and%20ascii(pw)%3E96", "", "", Different},
		"how many columns":       {"", "/items", "id=1'+order+by+7--+-", "", "", "id=1'+order+by+8--+-", "", Different},
		"with zeros before":      {"", "/items", "id=1'+and+ascii(pw)>00000000064", "", "", "id=1'+and+ascii(pw)>00000000096", "", Different},
		"with a point":           {"", "/items", "id=1'+and+ascii(pw)>64.0", "", "", "id=1'+and+ascii(pw)>96.0", "", Different},
		"before a comment":       {"", "/items", "id=1'+and+ascii(pw)>64--+-", "", "", "id=1'+and+ascii(pw)>96--+-", "", Different},
		"in hexadecimal":         {"", "/items", "id=1'+and+ascii(pw)>0x40", "", "", "id=1'+and+ascii(pw)>0x60", "", Different},
		"a period of time":       {js, "/api/ds/query", "", `{"expr":"rate(cups_total[5m])"}`, "", "", `{"expr":"rate(cups_total[15m])"}`, Similar},
		"the same":               {js, "/items", "", `{"id":"1' and ascii(pw)>64"}`, "", "", `{"id":"1' and ascii(pw)>64"}`, Same},
		"a port":                 {js, "/preview", "", `{"url":"http://127.0.0.1:6379/"}`, "", "", `{"url":"http://127.0.0.1:5432/"}`, Different},
		"a port of a host":       {js, "/preview", "", `{"url":"http://db.internal:6379/"}`, "", "", `{"url":"http://db.internal:5432/"}`, Different},
		"an hour":                {js, "/preview", "", `{"at":"08:15","by":"v1.2:15"}`, "", "", `{"at":"09:30","by":"v1.2:30"}`, Same},
		"a page":                 {"", "/items", "q=blue+cups&page=2", "", "", "q=blue+cups&page=3", "", Same},
		"a page of what is said": {js, "/items", "", `{"q":"cups (blue)","page":2}`, "", "", `{"q":"cups (blue)","page":3}`, Similar},
		"a dashboard and its time": {js, "/api/ds/query", "", `{"expr":"rate(cups_total[5m])","intervalMs":15000,"from":"1798272008626"}`, "", "",
			`{"expr":"rate(cups_total[5m])","intervalMs":30000,"from":"1798268408626"}`, Similar},
		"a query with its time": {js, "/api/ds/query", "", `{"sql":"SELECT avg(cups) WHERE at > '2026-12-27T01:15:00Z' AND at < 1798272008626"}`, "", "",
			`{"sql":"SELECT avg(cups) WHERE at > '2026-12-27T02:30:00Z' AND at < 1798275608626"}`, Similar},
		"a picture": {"image/png", "/pictures/1", "", "\x89PNG '(64)", "/pictures/2", "", "\x89PNG '(96)", Similar},
	} {
		if c.path2 == "" {
			c.path2 = c.path
		}
		event := func(path, query, body string) PayloadID {
			ev := &Event{Method: "POST", ContentType: c.contentType}
			ev.SetText(path, query, []byte(body))
			ev.SetStatus(500)
			return ev.PayloadID()
		}
		if got := event(c.path, c.query, c.body).Change(event(c.path2, c.query2, c.body2)).Tells(0.5); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	if n := numbers("/odata/Orders(7)/Items('A-7')", "", nil, ""); n != 0 {
		t.Error("the key of an entity is something to calculate with")
	}
	// Where nothing but errors come, the numbers tell nothing.
	for _, c := range []struct {
		change   Change
		rejected float64
		want     Change
	}{{OtherNumbers, 0, Different}, {OtherNumbers, 0.6, Different}, {OtherNumbers, 0.8, Similar}, {Different, 1, Different}, {Similar, 0, Similar}, {Same, 1, Same}} {
		if got := c.change.Tells(c.rejected); got != c.want {
			t.Errorf("%d with %.1f rejected: %d", c.change, c.rejected, got)
		}
	}
}

// The score goes by the answers, too. A page that asks for one order after
// another is refused each time, and whoever reads a database only now and then.
func TestScoreOfOtherNumbers(t *testing.T) {
	score := func(refused func(i int) bool) float64 {
		s, most := newSim(t), 0.0
		for i := range 60 {
			ev := req(client("203.0.113.9", "browser"), "POST", "/graphql", "", fmt.Sprintf(`{"query":"{ order(id: %d) { total } }"}`, 1000+i), 200)
			if refused(i) {
				ev.SetStatus(403)
			}
			most = max(most, s.step(ev, 700*time.Millisecond).Score)
		}
		return most
	}
	all, some := score(func(i int) bool { return i >= 4 }), score(func(i int) bool { return i%2 == 0 })
	if all > 20 || some < 40 {
		t.Errorf("%.0f points if all are refused, and %.0f if some are", all, some)
	}
}
