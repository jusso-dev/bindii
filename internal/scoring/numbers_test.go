package scoring

import "testing"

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
		"the same":               {js, "/items", "", `{"id":"1' and ascii(pw)>64"}`, "", "", `{"id":"1' and ascii(pw)>64"}`, Same},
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
		if got := event(c.path, c.query, c.body).Change(event(c.path2, c.query2, c.body2)); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	if n := numbers("/odata/Orders(7)/Items('A-7')", "", nil, ""); n != 0 {
		t.Error("the key of an entity is something to calculate with")
	}
}
