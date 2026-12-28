package scoring

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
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
	ev.Time, ev.ContentType = t0.Add(time.Duration(s.n)*2*time.Second), contentType
	ev.SearchGuess("", []byte(body), false)
	return s.d.Note(&ev, 1).GoesOn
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

// Whoever adds something that says nothing to what they try out fills in no form.
func TestDraftsThatHideSomething(t *testing.T) {
	for name, next := range map[string]func(i int) (query, body string){ // the third part of them are tries, or more
		"an empty form before each": func(i int) (string, string) {
			return "", []string{`{"code":""}`, `{"code":"","a":""}`, fmt.Sprintf(`{"code":"%d","a":""}`, i*7919)}[i%3]
		},
		"a password, and then more fields": func(i int) (string, string) {
			return "", fmt.Sprintf(`{"user":"ann","password":"guess%d"%s}`, i/3*7919, []string{"", `,"a":"1"`, `,"a":"1","b":"1"`}[i%3])
		},
		"the query, and a body that grows": func(i int) (string, string) {
			return fmt.Sprint("code=", i*7919), `{"a":"` + strings.Repeat("x", i%100) + `"}`
		},
	} {
		d, counted := NewDrafts(), 0
		for i := range 300 {
			query, body := next(i)
			ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", query, body, 422)
			ev.Time, ev.ContentType = t0.Add(time.Duration(i)*time.Second), "application/json"
			ev.SearchGuess(query, []byte(body), false)
			if !d.Note(&ev, 1).GoesOn {
				counted++
			}
		}
		if counted < 88 { // it may begin twelve a minute, and then none
			t.Errorf("%s: only %d of 100 count", name, counted)
		}
	}
	ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", "", "{}", 422)
	ev.ContentType = "application/json"
	if n := len(ev.readDraft([]byte(strings.Repeat("[", 4000) + "1" + strings.Repeat("]", 4000)))); n > 0 {
		t.Errorf("%d fields of a form that is too deep", n)
	}
}

func TestDraftsAreBounded(t *testing.T) {
	s := &refusals{d: NewDrafts()}
	ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", "", `{"a":"1"}`, 422)
	ev.ContentType = "application/json"
	ev.SearchGuess("", []byte(`{"a":"1"}`), false)
	for i := range uint64(3 * maxDesks) {
		s.d.Note(&ev, i)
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

// A program that waits for nothing is faster than somebody who types, also if it
// goes on with several forms at a time.
func TestDraftsThatAreTyped(t *testing.T) {
	for pause, want := range map[time.Duration]bool{99 * time.Millisecond: false, 100 * time.Millisecond: true, 2 * time.Second: true} {
		for _, forms := range []int{1, 5} {
			d, at := NewDrafts(), t0
			for step := range 30 {
				for f := range forms {
					body := fmt.Sprintf(`{"form":"%d","text":"%s"}`, f, strings.Repeat("x", 1+step))
					ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", "", body, 422)
					ev.Time, ev.ContentType = at, "application/json"
					ev.SearchGuess("", []byte(body), false)
					is := d.Note(&ev, 1)
					if goesOn, typed := is.GoesOn, is.Typed; step != 1 && goesOn != (step > 1) || typed != (want && goesOn) || is.Second != (typed && step == 1) {
						t.Fatalf("%d forms, one every %s, step %d: goes on %t, typed %t", forms, pause, step, goesOn, typed)
					}
				}
				at = at.Add(pause)
			}
		}
	}
}

// Some requests are no drafts, however much they look like it.
func TestDraftsThatAreNone(t *testing.T) {
	for name, c := range map[string]struct {
		change func(ev *Event)
		cut    bool
		want   bool
	}{
		"a form":                   {func(*Event) {}, false, true},
		"it is longer":             {func(*Event) {}, true, false},
		"nothing is saved":         {func(ev *Event) { ev.Method = "GET" }, false, false},
		"Bindii has answered":      {func(ev *Event) { ev.ByBindii = true }, false, false},
		"with a trick in a header": {func(ev *Event) { ev.tricks = 1 }, false, false},
		"with a trick in the form": {func(ev *Event) { ev.Encoding |= EncDouble }, false, false},
		"each at another address":  {func(ev *Event) { ev.RawPath += fmt.Sprint("/", ev.Time.Unix()) }, false, false},
	} {
		d, got := NewDrafts(), false
		for i := range 10 {
			body := fmt.Sprintf(`{"text":"%s"}`, strings.Repeat("x", 1+i))
			ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", "", body, 422)
			ev.Time, ev.ContentType = t0.Add(time.Duration(i)*time.Second), "application/json"
			c.change(&ev)
			ev.SearchGuess("", []byte(body), c.cut)
			got = d.Note(&ev, 1).GoesOn
		}
		if got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// Many forms begin with the same letters.
func TestDraftsThatBeginAlike(t *testing.T) {
	d, counted := NewDrafts(), 0
	for i := range 300 {
		name := "smith" + strings.Repeat(string(rune('a'+i/5%26)), 5+i/130)
		body := fmt.Sprintf(`{"name":"%s"}`, name[:2+2*(i%5)])
		ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", "", body, 422)
		ev.Time, ev.ContentType = t0.Add(time.Duration(i)*1500*time.Millisecond), "application/json"
		ev.SearchGuess("", []byte(body), false)
		if !d.Note(&ev, 1).GoesOn {
			counted++
		}
	}
	if counted > 3 {
		t.Errorf("%d of 300 count", counted)
	}
}

// Another password counts, however seldom there is one, and whatever goes on with it.
func TestDraftsWithPasswords(t *testing.T) {
	d, at := NewDrafts(), t0
	for i := range 20 {
		for step, more := range []string{"", `,"a":"1"`, `,"a":"1","b":"1"`} {
			body := fmt.Sprintf(`{"user":"ann","password":"guess%d"%s}`, i*7919, more)
			ev := req(client("192.0.2.1", "a browser"), "POST", "/login", "", body, 422)
			ev.Time, ev.ContentType = at, "application/json"
			ev.SearchGuess("", []byte(body), false)
			if is := d.Note(&ev, 1); i > 0 && is.GoesOn != (step > 0) || is.Second {
				t.Fatalf("password %d, step %d: %+v", i, step, is)
			}
			at = at.Add(10 * time.Second)
		}
	}
}

// Bindii sees the last of two values with the same name, the application may take the
// first, and a time in the query says nothing.
func TestDraftsWithNamesTwiceAndTimes(t *testing.T) {
	for name, c := range map[string]struct {
		query, body string // with a number, and with what grows
		want        bool
	}{
		"once":                    {"", `{"code":"1","note":"GROWS"}`, true},
		"twice":                   {"", `{"code":"NUMBER","code":"GROWS"}`, false},
		"twice, further in":       {"", `{"a":[{"b":{}},{"code":"NUMBER","code":"GROWS"}]}`, false},
		"once in each of a list":  {"", `{"a":[{"code":"1"},{"code":"GROWS"}]}`, true},
		"the time in the query":   {"_=TIME", `{"note":"GROWS"}`, true},
		"in seconds":              {"ts=SECONDS", `{"note":"GROWS"}`, true},
		"a time that is to come":  {"ts=SOON", `{"note":"GROWS"}`, true},
		"another day":             {"ts=LATER", `{"note":"GROWS"}`, false},
		"an order that is a time": {"order=TIME", `{"note":"GROWS"}`, false},
		"a number in the query":   {"code=77NUMBER", `{"note":"GROWS"}`, false},
		"another time long ago":   {"code=1000NUMBER", `{"note":"GROWS"}`, false},
		"the same name elsewhere": {"", `{"a":{"code":"1"},"code":"GROWS"}`, true},
	} {
		d, got := NewDrafts(), false
		for i := range 10 {
			at := t0.Add(time.Duration(i) * time.Second)
			fill := strings.NewReplacer("NUMBER", fmt.Sprint(100000+i), "GROWS", strings.Repeat("x", 1+i), "TIME", fmt.Sprint(at.UnixMilli()), "SECONDS", fmt.Sprint(at.Unix()), "SOON", fmt.Sprint(at.Unix()+60), "LATER", fmt.Sprint(at.Unix()+7*24*60*60))
			query, body := fill.Replace(c.query), fill.Replace(c.body)
			ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", query, body, 422)
			ev.Time, ev.ContentType = at, "application/json"
			ev.SearchGuess(query, []byte(body), false)
			got = d.Note(&ev, 1).GoesOn
		}
		if got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// An address begins twelve forms a minute, at however many endpoints.
func TestDraftsAtManyEndpoints(t *testing.T) {
	d, free := NewDrafts(), 0
	for i := range 120 { // an empty form and then something new, each second at the next of six
		body := `{"code":""}`
		if i%2 == 1 {
			body = fmt.Sprintf(`{"code":"%d"}`, i*7919)
		}
		ev := req(client("192.0.2.1", "a browser"), "POST", "/orders/check", "", body, 422)
		ev.Time, ev.ContentType = t0.Add(time.Duration(i)*time.Second), "application/json"
		ev.SearchGuess("", []byte(body), false)
		if d.Note(&ev, uint64(1+i/2%6)).GoesOn && i%2 == 1 {
			free++
		}
	}
	if free > 24 {
		t.Errorf("%d of 60 were free within two minutes", free)
	}
}

// Many addresses do not make Bindii forget at once what one of them has begun, and it
// does not remember them all.
func TestStartsAreBounded(t *testing.T) {
	d := NewDrafts()
	for range maxStarts {
		d.startsOf("192.0.2.1").begun.add(t0.UnixNano())
	}
	for i := range maxDesks {
		d.startsOf(fmt.Sprint("others", i)).begun.add(t0.UnixNano())
	}
	if d.startsOf("192.0.2.1").begun.add(t0.UnixNano()) {
		t.Error("another one is free")
	}
	for i := range 5 * maxDesks {
		d.startsOf(fmt.Sprint("more", i))
	}
	if n := len(d.begun) + len(d.oldBegun); n > 2*maxDesks {
		t.Errorf("%d addresses", n)
	}
}

// The first of a form is taken back for the client that sent it only: it counted for
// that browser.
func TestDraftsOfTwoBrowsers(t *testing.T) {
	for _, first := range []string{"a browser", "another"} {
		d, second := NewDrafts(), false
		for i := range 4 { // two forms, so that it is known that they go on
			body, browser := fmt.Sprintf(`{"text":"%c%s"}`, 'a'+i/2, strings.Repeat("x", i%2)), "a browser"
			if i%2 == 0 {
				browser = first
			}
			ev := req(client("192.0.2.1", browser), "POST", "/orders/check", "", body, 422)
			ev.Time, ev.ContentType = t0.Add(time.Duration(i)*time.Second), "application/json"
			ev.SearchGuess("", []byte(body), false)
			second = d.Note(&ev, 1).Second
		}
		if second != (first == "a browser") {
			t.Errorf("%s: %t", first, second)
		}
	}
}

// Large forms take up no more than a few megabytes, however many addresses send them,
// and what somebody types meanwhile is still known.
func TestDraftsTakeUpLittle(t *testing.T) {
	modeltest.Simulation(t)
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc) // #nosec G115 -- a size
	}
	d, before := NewDrafts(), heap()
	send := func(ip, body string, at time.Duration) Draft {
		ev := req(client(ip, "a browser"), "POST", "/orders/check", "", body, 422)
		ev.Time, ev.ContentType = t0.Add(at), "application/json"
		ev.SearchGuess("", []byte(body), false)
		return d.Note(&ev, 1)
	}
	typed := 0
	const addresses = 2*maxDesks - 100
	for i := range addresses {
		at := time.Duration(i) * 100 * time.Millisecond
		for n := range maxDrafts + 2 {
			var b strings.Builder
			for f := range maxDraftFields {
				fmt.Fprintf(&b, `"f%d":"%d-%d",`, f, i, n)
			}
			send(fmt.Sprintf("10.0.%d.%d", i>>8, i&255), "{"+strings.TrimSuffix(b.String(), ",")+"}", at)
		}
		if i%20 == 0 && send("192.0.2.1", `{"text":"`+strings.Repeat("x", 1+i/20%100)+`"}`, at).Typed {
			typed++
		}
	}
	if took := (heap() - before) >> 20; took > 14 {
		t.Errorf("%d MB", took)
	}
	if want := addresses / 20 * 9 / 10; typed < want {
		t.Errorf("%d drafts of somebody else are known, want %d", typed, want)
	}
	n := 0
	for _, at := range d.cur {
		for _, x := range at.drafts {
			n += len(x.fields)
		}
	}
	if n != d.fields {
		t.Errorf("%d fields, and %d are counted", n, d.fields)
	}
	runtime.KeepAlive(d)
}
