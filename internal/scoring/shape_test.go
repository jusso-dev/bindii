package scoring

import (
	"hash/maphash"
	"testing"
)

func TestShape(t *testing.T) {
	seed := maphash.MakeSeed()
	type request struct {
		method, path, query, body string
		form                      bool
		kind                      string
	}
	shape := func(r request) uint64 {
		return Shape(seed, ShapeUsual, r.method, r.path, r.query, r.body, r.kind, r.form)
	}
	const uuid, other = "0e3cc6c1-5b0c-4c1b-9d39-6c5a3c0a8d11", "6fd2a1f0-1c7f-4a55-8b1d-3f0f7a4f2c10"
	for name, c := range map[string]struct {
		as   request
		same []request
		not  []request
	}{
		"query": {
			request{path: "/orders/7", query: "q=blue+kettle&id=7&from=2026-12-26"},
			[]request{
				{path: "/orders/8", query: "q=blue+kettle&id=123456&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue%20kettle&id=7&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue%20kettle&id=7&from=2027-01-02"},
			},
			[]request{
				{method: "PUT", path: "/orders/7", query: "q=blue+kettle&id=7&from=2026-12-26"},
				{path: "/orders/7'", query: "q=blue+kettle&id=7&from=2026-12-26"},
				{path: "/orders/7;x", query: "q=blue+kettle&id=7&from=2026-12-26"},
				{path: "/orders/7/", query: "q=blue+kettle&id=7&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle'&id=7&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle&id=7%27&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle&id=-7&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle&id[]=7&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle&id=%03&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle&id=7.1&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle&id=0x7&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue2+kettle&id=7&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle&id=7&from=2026-12-26'"},
				{path: "/orders/7", query: "q=blue+kettle%26id=7&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle&id%3D7&from=2026-12-26"},
				{path: "/orders/7", query: "q=Blue+kettle&id=7&from=2026-12-26"},
				{path: "/orders/7", query: "q=blue+kettle&id=7&from=2026-12-26&"},
				{path: "/orders/7", query: "q=blue+kettle&id=&from=2026-12-26"},
			},
		},
		"JSON": {
			request{path: "/graphql", body: `{"q":"orders","id":7,"user":"` + uuid + `"}`},
			[]request{{path: "/graphql", body: `{"q":"orders","id":81,"user":"` + other + `"}`}},
			[]request{
				{path: "/graphql", body: `{"q":"orders'","id":7,"user":"` + uuid + `"}`},
				{path: "/graphql", body: `{"q":["orders"],"id":7,"user":"` + uuid + `"}`},
				{path: "/graphql", body: `{"q":"orders","id":"7","user":"` + uuid + `"}`},
				{path: "/graphql", body: `{"q":"orders","id":7,"user":"` + uuid + `"`},
				{path: "/graphql", body: `{"q":"orders","id":7,"user":"Jy1PUiAxPTEtLSBhbmQgbW9yZQ"}`},
				{path: "/graphql", query: `{"q":"orders","id":7,"user":"` + uuid + `"}`},
			},
		},
		"addresses": {
			request{path: "/preview", body: `{"url":"http://93.184.216.34:80/a/7","from":"10.0.0.7:80","v":1.5}`},
			[]request{{path: "/preview", body: `{"url":"http://93.184.216.34:80/a/7","from":"10.0.0.7:80","v":12.75}`}},
			[]request{
				{path: "/preview", body: `{"url":"http://93.184.216.35:80/a/7","from":"10.0.0.7:80","v":1.5}`},
				{path: "/preview", body: `{"url":"http://93.184.216.34:81/a/7","from":"10.0.0.7:80","v":1.5}`},
				{path: "/preview", body: `{"url":"http://93.184.216.34:80/a/8","from":"10.0.0.7:80","v":1.5}`},
				{path: "/preview", body: `{"url":"http://93.184.216.34:80/a/7","from":"10.0.0.8:80","v":1.5}`},
				{path: "/preview", body: `{"url":"http://93.184.216.34:80/a/7","from":"10.0.0.7:81","v":1.5}`},
			},
		},
		"address in JSON with escapes": {
			request{path: "/preview", body: `{"url":"http:\/\/db:5432\/"}`}, nil,
			[]request{{path: "/preview", body: `{"url":"http:\/\/db:5433\/"}`}},
		},
		"address in an address": {
			request{path: "/preview", query: "url=http%3A%2F%2Fdb%3A5432&next=x%253A%252F%252Fdb%253A1"}, nil,
			[]request{{path: "/preview", query: "url=http%3A%2F%2Fdb%3A5433&next=x%253A%252F%252Fdb%253A1"}, {path: "/preview", query: "url=http%3A%2F%2Fdb%3A5432&next=x%253A%252F%252Fdb%253A2"}},
		},
		"broken escape": {
			request{path: "/", query: "q=50%25"}, nil,
			[]request{{path: "/", query: "q=50%"}, {path: "/", query: "q=50%2525"}},
		},
		"what a database calculates": {
			request{path: "/items", query: "id=1'+and+ascii(substring(pw,1,1))>64--+-&page=2"},
			[]request{{path: "/items", query: "id=1'+and+ascii(substring(pw,1,1))>64--+-&page=3"}},
			[]request{
				{path: "/items", query: "id=1'+and+ascii(substring(pw,1,1))>96--+-&page=2"},
				{path: "/items", query: "id=1'+and+ascii(substring(pw,2,1))>64--+-&page=2"},
			},
		},
		"the same in JSON": {
			request{path: "/items", body: `{"id":"1\" and ascii(substring(pw,1,1))<64","page":2}`},
			[]request{{path: "/items", body: `{"id":"1\" and ascii(substring(pw,1,1))<64","page":3}`}},
			[]request{{path: "/items", body: `{"id":"1\" and ascii(substring(pw,1,1))<96","page":2}`}},
		},
		"in XML": {
			request{path: "/items", body: `<item><id>1' and ascii(substring(pw,1,1))>64</id><page>2</page></item>`},
			[]request{{path: "/items", body: `<item><id>1' and ascii(substring(pw,1,1))>64</id><page>3</page></item>`}},
			[]request{{path: "/items", body: `<item><id>1' and ascii(substring(pw,1,1))>96</id><page>2</page></item>`}},
		},
		"in XML with a text as it is": {
			request{path: "/items", body: `<id><![CDATA[1' and ascii(substring(pw,1,1))<64]]></id>`}, nil,
			[]request{{path: "/items", body: `<id><![CDATA[1' and ascii(substring(pw,1,1))<96]]></id>`}},
		},
		"in the path": {
			request{path: "/items/1'%20and%20ascii(pw)%3E64"}, nil,
			[]request{{path: "/items/1'%20and%20ascii(pw)%3E96"}, {path: "/items/1%27%20and%20ascii%28pw%29%3E64"}},
		},
		"the key of an entity": {
			request{path: "/odata/Orders(7)/Items('A-7')"},
			[]request{{path: "/odata/Orders(8)/Items('A-7')"}},
			[]request{{path: "/odata/Orders(7)/Items('A-7'')"}, {path: "/odata/Orders(7-1)/Items('A-7')"}},
		},
		"what else is the same": {
			request{path: "/", body: "a", kind: "application/json"}, nil,
			[]request{{path: "/", body: "a", kind: "application/xml"}, {path: "/", body: "a"}},
		},
		"form": {
			request{path: "/save", body: "name=blue+mug&qty=3", form: true},
			[]request{{path: "/save", body: "name=blue%20mug&qty=12", form: true}},
			[]request{{path: "/save", body: "name=blue%20mug%27&qty=12", form: true}, {path: "/save", query: "name=blue+mug&qty=3"}},
		},
	} {
		want := shape(c.as)
		for _, r := range c.same {
			if shape(r) != want {
				t.Errorf("%s: %+v is not the same", name, r)
			}
		}
		for _, r := range c.not {
			if shape(r) == want {
				t.Errorf("%s: %+v is the same", name, r)
			}
		}
	}
}

func TestShapeWithOtherNumbers(t *testing.T) {
	seed := maphash.MakeSeed()
	const id = `{"id":"1' and ascii(pw)>64","page":2}`
	for name, c := range map[string]struct {
		query, body, query2, body2 string
		words, exact               bool // the same
	}{
		"calculated":           {"", id, "", `{"id":"1' and ascii(pw)>96","page":3}`, true, false},
		"the same":             {"q=1", id, "q=1", id, true, true},
		"another page":         {"page=1", "", "page=99999999999999999999", "", true, false},
		"a day":                {"from=2026-12-26&to=2026-12-27T08:15:00", "", "from=2026-12-27&to=2026-12-28T09:30:59", "", true, true},
		"a day that is none":   {"from=2026-12-26", "", "from=2026-99-99", "", true, false},
		"no day in February":   {"from=2026-02-28", "", "from=2026-02-30", "", true, false},
		"since 1970":           {"from=1798272008626", `{"to":1798272008}`, "from=1798275608626", `{"to":1798275608}`, true, true},
		"escaped":              {"at=2026-12-26T08%3A15%3A00Z", "", "at=2026-12-27T09%3A16%3A01Z", "", true, true},
		"the number of it":     {"requestId=SQR17", `{"traceId":"a1","q":"cups"}`, "requestId=SQR18", `{"traceId":"b2","q":"cups"}`, false, true},
		"another word":         {"q=cups", "", "q=mugs", "", false, false},
		"a quote":              {"q=cups", "", "q=cups'", "", false, false},
		"minutes without time": {"q=a:15", "", "q=a:16", "", true, false},
	} {
		shape := func(like Likeness, query, body string) uint64 {
			return Shape(seed, like, "POST", "/items", query, body, "", false)
		}
		if got := shape(ShapeWords, c.query, c.body) == shape(ShapeWords, c.query2, c.body2); got != c.words {
			t.Errorf("%s: the words are the same: %t", name, got)
		}
		if got := shape(ShapeExact, c.query, c.body) == shape(ShapeExact, c.query2, c.body2); got != c.exact {
			t.Errorf("%s: exactly the same: %t", name, got)
		}
	}
	if q := "page=2&q=cups"; Shape(seed, ShapeWords, "GET", "/items/7", q, "", "", false) != Shape(seed, ShapeUsual, "GET", "/items/7", q, "", "", false) {
		t.Error("without anything to calculate with, the words are not as usual")
	}
}

// Whatever is put into a request, other than digits in a number or an id, makes
// it another one. Only then is it safe to let off what worked before.
func FuzzShapeSeesEveryCharacter(f *testing.F) {
	for _, s := range []string{"", "q=blue&id=7", `{"q":"orders","id":12,"at":"2026-12-26T16:00:00Z"}`, "0e3cc6c1-5b0c-4c1b-9d39-6c5a3c0a8d11", "\x03\x04", "a.b-c_d+e", "9f86d081884c7d659a2feaa0c55ad015"} {
		f.Add(s, uint(1), byte('\''), false)
		f.Add(s, uint(3), byte(3), true)
		f.Add(s, uint(0), byte('-'), false)
	}
	seed := maphash.MakeSeed()
	f.Fuzz(func(t *testing.T, s string, at uint, c byte, inPath bool) {
		if isAlnum(c) || len(s) > 4<<10 {
			return
		}
		i := int(at % uint(len(s)+1)) // #nosec G115 -- less than the length
		with := s[:i] + string([]byte{c}) + s[i:]
		shape := func(s string) uint64 {
			if inPath {
				return Shape(seed, ShapeUsual, "GET", s, "", "", "", false)
			}
			return Shape(seed, ShapeUsual, "POST", "/", "", s, "", false)
		}
		if shape(s) == shape(with) {
			t.Errorf("%q is the same as %q", with, s)
		}
	})
}
