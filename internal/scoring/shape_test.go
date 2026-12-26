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
	}
	shape := func(r request) uint64 { return Shape(seed, r.method, r.path, r.query, r.body, r.form) }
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
				return Shape(seed, "GET", s, "", "", false)
			}
			return Shape(seed, "POST", "/", "", s, false)
		}
		if shape(s) == shape(with) {
			t.Errorf("%q is the same as %q", with, s)
		}
	})
}
