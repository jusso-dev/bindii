package scoring

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// fillIn returns what a page sends to be checked while somebody fills in a form of
// five fields: after each field, or after each few letters.
func fillIn(r *rand.Rand, letters int) (all []string) {
	word := func() string {
		b := make([]byte, 4+r.IntN(5))
		for i := range b {
			b[i] = byte('a' + r.IntN(26))
		}
		return string(b)
	}
	names := []string{"name", "street", "town", "phone", "email"}
	full := []string{word() + " " + word(), word() + " street " + fmt.Sprint(1+r.IntN(200)), word(), fmt.Sprint(400000000 + r.IntN(99999999)), word() + "@" + word() + ".example"}
	have := make([]string, len(full))
	for f, value := range full {
		for n := min(letters, len(value)); ; n = min(n+letters, len(value)) {
			have[f] = value[:n]
			parts := make([]string, len(full))
			for i := range full {
				parts[i] = fmt.Sprintf("%q:%q", names[i], have[i])
			}
			all = append(all, "{"+strings.Join(parts, ",")+"}")
			if n == len(value) {
				break
			}
		}
	}
	return all[:len(all)-1] // the last one is complete
}

type refusals struct {
	d *Drafts
	n int
}

func (s *refusals) send(ip, contentType, body string, status int) bool {
	s.n++
	ev := req(client(ip, "a browser"), "POST", "/orders/check", "", body, status)
	ev.Time, ev.ContentType = t0.Add(time.Duration(s.n)*time.Second), contentType
	ev.SearchGuess("", []byte(body), false)
	return s.d.GoesOn(&ev, 1)
}

func TestDraftsOfForms(t *testing.T) {
	const asJSON, asForm = "application/json", "application/x-www-form-urlencoded"
	for name, letters := range map[string]int{"after each field": 100, "after four letters": 4} {
		for _, people := range []int{1, 5} {
			r := rand.New(rand.NewPCG(1, 1)) // #nosec G404 -- the same each time
			s := &refusals{d: NewDrafts()}
			desks, sent, counted := make([][]string, people), 0, 0
			for range 400 {
				p := r.IntN(people)
				if len(desks[p]) == 0 {
					desks[p] = fillIn(r, letters)
				}
				if sent++; !s.send("192.0.2.1", asJSON, desks[p][0], 422) {
					counted++
				}
				desks[p] = desks[p][1:]
			}
			if 100*counted > 10*sent {
				t.Errorf("%s, %d people: %d of %d drafts count", name, people, counted, sent)
			}
		}
	}
	for name, c := range map[string]struct {
		contentType string
		bodies      []string
		status      int
		want        bool // for the last one
	}{
		"a form":                         {asForm, []string{"name=a&town=", "name=ann&town=", "name=ann&town=b", "name=ann&town=bath"}, 422, true},
		"empty fields are left out":      {asJSON, []string{`{"a":"1"}`, `{"a":"1","b":"2"}`, `{"a":"1","b":"2","c":"3"}`}, 422, true},
		"fields in fields":               {asJSON, []string{`{"to":{"town":"b"}}`, `{"to":{"town":"ba"}}`, `{"to":{"town":"bath"}}`}, 400, true},
		"another value":                  {asForm, []string{"name=a&town=x", "name=ann&town=x", "name=bob&town=x"}, 422, false},
		"something before it":            {asForm, []string{"name=a", "name=ann", "name=xann"}, 422, false},
		"less":                           {asForm, []string{"name=ann", "name=anna", "name=ann"}, 422, false},
		"a field less":                   {asForm, []string{"name=a&town=x", "name=ann&town=x", "name=anna"}, 422, false},
		"another error":                  {asForm, []string{"name=a", "name=an", "name=ann"}, 500, false},
		"a trick at the end":             {asForm, []string{"name=a", "name=an", "name=an+uN%2F**%2FiOn+sE%2F**%2FlEcT"}, 422, false},
		"another password":               {asForm, []string{"user=ann&password=first", "user=ann&password=first1", "user=ann&password=first12"}, 422, false},
		"no form":                        {"text/plain", []string{"a", "ab", "abc"}, 422, false},
		"broken":                         {asJSON, []string{`{"a":"1`, `{"a":"12`, `{"a":"123`}, 400, false},
		"the same in a list, one behind": {asJSON, []string{`{"a":["x"]}`, `{"a":["x","y"]}`, `{"a":["x","y","z"]}`}, 422, true},
	} {
		s, got := &refusals{d: NewDrafts()}, false
		for _, body := range c.bodies {
			got = s.send("192.0.2.1", c.contentType, body, c.status)
		}
		if got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
	s := &refusals{d: NewDrafts()}
	for i, body := range fillIn(rand.New(rand.NewPCG(2, 2)), 4) { // #nosec G404 -- the same each time
		if s.send(fmt.Sprint("192.0.2.", i+1), asJSON, body, 422) {
			t.Error("a draft of somebody else goes on")
		}
	}
}

func TestDraftsOfOneWhoTriesThingsOut(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 3)) // #nosec G404 -- the same each time
	for name, next := range map[string]func(i int) string{
		"small changes": func(int) string {
			return []string{`{"name":123,"price":5}`, `{"name":"","price":5}`, `{"price":5}`, `{"name":"x","price":"five"}`, `{"name":"x","price":-1}`, `{"name":"x","price":5,"admin":true}`,
				`{"title":"x","cost":5}`, `{"name":"x","price":5.5}`, `{"name":"xxxxxxxx","price":5}`, `{"name":null,"price":0}`}[r.IntN(10)]
		},
		"a list": func(i int) string { return fmt.Sprintf(`{"name":"tea","size":"","colour":"","code":"%d"}`, i*7919) },
		"one field after another": func(i int) string {
			var b strings.Builder
			for n := range 1 + i%100 {
				fmt.Fprintf(&b, `"field%d":1,`, i/100*100+n)
			}
			return "{" + b.String() + `"q":"x"}`
		},
	} {
		s, counted := &refusals{d: NewDrafts()}, 0
		for i := range 300 {
			if !s.send("192.0.2.1", "application/json", next(i), 422) {
				counted++
			}
		}
		if counted < 200 {
			t.Errorf("%s: only %d of 300 count", name, counted)
		}
	}
}

func TestDraftsAreBounded(t *testing.T) {
	s := &refusals{d: NewDrafts()}
	ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", "", `{"a":"1"}`, 422)
	ev.ContentType = "application/json"
	ev.SearchGuess("", []byte(`{"a":"1"}`), false)
	for i := range uint64(3 * maxDesks) {
		s.d.GoesOn(&ev, i)
	}
	if n := len(s.d.cur) + len(s.d.old); n > 2*maxDesks {
		t.Errorf("%d desks", n)
	}
	for i := range 200 {
		s.send("192.0.2.1", "application/json", fmt.Sprintf(`{"a%d":"%d"}`, i, i), 422)
	}
	for _, at := range s.d.cur {
		if len(at.drafts) > maxDrafts || len(at.names) > 2*maxDraftFields {
			t.Errorf("%d drafts and %d names", len(at.drafts), len(at.names))
		}
	}
	if n := len(ev.readDraft([]byte(`{"a":"` + strings.Repeat("x", maxDraft) + `"}`))); n > 0 {
		t.Errorf("%d fields of a form that is too large", n)
	}
}

// What a page sends while people fill in forms does not add up to a score.
func TestDraftsStayLow(t *testing.T) {
	for _, people := range []int{1, 10} {
		r := rand.New(rand.NewPCG(4, 4)) // #nosec G404 -- the same each time
		type step struct {
			at     time.Duration
			body   string
			status int
		}
		var all []step
		for range people {
			for at := time.Duration(r.Int64N(int64(time.Minute))); at < 5*time.Minute; at += time.Duration(r.Int64N(int64(2 * time.Minute))) {
				bodies := fillIn(r, 4)
				for i, b := range bodies {
					status := 422
					if i == len(bodies)-1 {
						status = 200
					}
					all = append(all, step{at, b, status})
					at += time.Second + time.Duration(r.Int64N(int64(time.Second)))
				}
			}
		}
		slices.SortStableFunc(all, func(a, b step) int { return int(a.at - b.at) })
		s, highest := newSim(t), Result{}
		for _, x := range all {
			ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", "", x.body, x.status)
			ev.ContentType = "application/json"
			ev.SearchGuess("", []byte(x.body), false)
			s.now = t0.Add(x.at)
			if got := s.step(ev, 0); got.Score > highest.Score {
				highest = got
			}
		}
		if highest.Score >= 40 {
			t.Errorf("%d people: %v for %+v", people, highest.Score, highest.Reasons)
		}
	}
}
