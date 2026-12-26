package scoring

import (
	"fmt"
	"strings"
	"testing"
)

// Whatever comes before it, a password that is another one makes another guess,
// and a quote more is another payload.
func FuzzPayload(f *testing.F) {
	for _, body := range []string{
		"", "user=cook&note=tea", `{"user":"cook","otp":["4","7"],"at":"2026-12-26T08:00:07.123Z"}`, "<login><user>cook</user><pin>4711</pin></login>",
		"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\nx\r\n--b\r\nContent-Disposition: form-data; name=\"pin\"\r\n\r\n4711\r\n--b--\r\n",
		`p%61ss%77ord=%C3%A9&\u0070in`, "a=" + strings.Repeat("b", 5000), strings.Repeat("a=b&", 1200),
	} {
		f.Add("/login", "next=/&id=7", body, asForm, "text/html", "/login?error=1", uint16(401))
		f.Add("/api/unlock/4711", body, "", "application/json", "", "", uint16(200))
	}
	f.Fuzz(func(t *testing.T, path, query, body, contentType, answer, location string, status uint16) {
		event := func(body string) *Event {
			ev := &Event{Method: "POST", ContentType: contentType}
			ev.SetText(path, query, []byte(body))
			ev.SetStatus(int(status))
			ev.SetAnswer(answer, location)
			_ = ev.Rejected()
			return ev
		}
		ev := event(body)
		if ev.PayloadID().Change(event(body).PayloadID()) != Same {
			t.Errorf("%q differs from itself", body)
		}
		if ev.PayloadHash == event(body+"'").PayloadHash && !ev.formRefused && !ev.basicRefused() {
			t.Errorf("%q is the same with a quote", body)
		}
		if ev.judged() && !strings.Contains(body, "\n") && len(body) < 60<<10 {
			a, b := event(body+"&password=kettle").PayloadID(), event(body+"&password=teapot").PayloadID()
			if a.Change(b) != Different {
				t.Errorf("after %q another password is no other guess", body)
			}
		}
	})
}

const asForm = "application/x-www-form-urlencoded"

// Which word is the value of which field.
func TestNamesOfValues(t *testing.T) {
	const part = "--b\r\nContent-Disposition: form-data; name=\"%s\"%s\r\n\r\n%s\r\n"
	parts := fmt.Sprintf(part, "photo", "; filename=\"a.jpg\"\r\nContent-Type: image/jpeg", "tea leaves") + fmt.Sprintf(part, "note", "", "black or green") + "--b--\r\n"
	for text, want := range map[string]string{
		"user=cook&pin=4711":                                          "user:cook pin:4711",
		`{"user":"cook","pin": 4711}`:                                 "user:cook pin:4711",
		`{"otp":["4","7","1"],"at":"noon"}`:                           "otp:4 otp:7 otp:1 at:noon",
		`{"otp":[4,7],"tags":["a", "b"]}`:                             "otp:4 otp:7 tags:a tags:b",
		"<l><user>cook</user><pin>4711</pin></l>":                     "user:cook pin:4711",
		`<pin nonce="">4711</pin>`:                                    "",
		"pin 4711":                                                    "",
		"--x\r\nContent-Disposition: form-data; name=\"pin\"\n\n4711": "pin:4711",
		parts: "photo:tea* photo:leaves* note:black note:or note:green",
	} {
		words, _ := tokens(text)
		var f fields
		var got []string
		for _, w := range words {
			if name := f.next(w); name != "" {
				v := name + ":" + w.text
				if f.in && f.file {
					v += "*"
				}
				got = append(got, v)
			}
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%q: %s, want %s", text, s, want)
		}
	}
}

func TestChangeOfPayload(t *testing.T) {
	event := func(path, contentType, body string, status int) PayloadID {
		ev := &Event{Method: "POST", ContentType: contentType}
		ev.SetText(path, "", []byte(body))
		ev.SetStatus(status)
		return ev.PayloadID()
	}
	var b strings.Builder
	for i := range 200 { // words that are all different
		b.WriteString(string(rune('a'+i%26)) + "ettle" + strings.Repeat("s", i/26) + " ")
	}
	long := b.String()
	parts := func(boundary string) string {
		return "--" + boundary + "\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\ntea\r\n--" + boundary + "--\r\n"
	}
	for name, c := range map[string]struct {
		a, b PayloadID
		want Change
	}{
		"the same":                    {event("/a", asForm, "q=tea", 400), event("/a", asForm, "q=tea", 200), Same},
		"another time":                {event("/a", asForm, "q=tea&t=1798272008", 400), event("/a", asForm, "q=tea&t=1798272013", 400), Same},
		"another word":                {event("/a", asForm, "q=tea", 400), event("/a", asForm, "q=coffee", 400), Different},
		"another word in a long text": {event("/a", asForm, "q="+long+"tea", 400), event("/a", asForm, "q="+long+"coffee", 400), Similar},
		"another password":            {event("/a", asForm, "password=kettle&q="+long, 401), event("/a", asForm, "password=teapot&q="+long, 401), Different},
		"which nobody judged":         {event("/a", asForm, "password=kettle&q="+long, 409), event("/a", asForm, "password=teapot&q="+long, 409), Similar},
		"or only once":                {event("/a", asForm, "password=kettle&q="+long, 500), event("/a", asForm, "password=teapot&q="+long, 401), Similar},
		"an escaped name":             {event("/a", asForm, "user%5Fpin=4711&q="+long, 401), event("/a", asForm, "user%5Fpin=4712&q="+long, 401), Different},
		"too short for a code":        {event("/a", asForm, "pin=17&q="+long, 401), event("/a", asForm, "pin=18&q="+long, 401), Similar},
		"another boundary of Go":      {event("/a", "multipart/form-data", parts(strings.Repeat("0a1b2c", 10)), 400), event("/a", "multipart/form-data", parts(strings.Repeat("9f8e7d", 10)), 400), Same},
		"and of a browser":            {event("/a", "multipart/form-data", parts("----WebKitFormBoundary7MA4YWxkTrZu0gW"), 400), event("/a", "multipart/form-data", parts("----WebKitFormBoundaryQx9ZrT2LkPv8Ns1d"), 400), Same},
		"and of Firefox":              {event("/a", "multipart/form-data", parts("---------------------------41184676334318642723"), 400), event("/a", "multipart/form-data", parts("---------------------------90357211864927350118"), 400), Same},
		"another token in base64":     {event("/a", asForm, "t=Zm9vYmF6%2BYmFyMTIzNDU2Nzg5MA%3D%3D&q=tea", 400), event("/a", asForm, "t=YmF6Zm9v%2FcXV4OTg3NjU0MzIxMA%3D%3D&q=tea", 400), Same},
	} {
		if got := c.a.Change(c.b); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

// What says that an application has refused a password.
func TestRefusedForms(t *testing.T) {
	const html = "text/html; charset=utf-8"
	for name, c := range map[string]struct {
		method, contentType, body string
		status                    int
		answer, location          string
		byBindii, want            bool
	}{
		"the form again":              {"POST", asForm, "user=cook&password=teapot", 200, html, "", false, true},
		"in XHTML":                    {"POST", asForm, "user=cook&password=teapot", 200, "application/xhtml+xml", "", false, true},
		"back to the form":            {"POST", asForm, "user=cook&password=teapot", 302, html, "/login", false, true},
		"back, with a slash":          {"POST", asForm, "user=cook&password=teapot", 303, "", "https://shop.example/login/?next=/", false, true},
		"back, only a query":          {"POST", asForm, "user=cook&password=teapot", 302, "", "?again=1", false, true},
		"to an address with an error": {"POST", asForm, "user=cook&password=teapot", 302, "", "/signin?message=Invalid+password", false, true},
		"by 401":                      {"POST", "application/json", `{"password":"teapot"}`, 401, "application/json", "", false, true},

		"signed in":                 {"POST", asForm, "user=cook&password=teapot", 302, html, "/dashboard", false, false},
		"where the redirect is odd": {"POST", asForm, "user=cook&password=teapot", 302, html, "http://[", false, false},
		"kept, with 304":            {"POST", asForm, "user=cook&password=teapot", 304, "", "/login", false, false},
		"no password":               {"POST", asForm, "user=cook&password=", 200, html, "", false, false},
		"a search":                  {"POST", asForm, "q=teapot", 200, html, "", false, false},
		"a page":                    {"GET", asForm, "user=cook&password=teapot", 200, html, "", false, false},
		"data":                      {"POST", asForm, "user=cook&password=teapot", 200, "application/json", "", false, false},
		"a program":                 {"POST", "application/json", `{"password":"teapot"}`, 200, html, "", false, false},
		"by Bindii":                 {"POST", asForm, "user=cook&password=teapot", 200, html, "", true, false},
		"too large":                 {"POST", asForm, "user=cook&password=teapot", 413, html, "", false, false},
	} {
		ev := &Event{Method: c.method, ContentType: c.contentType, ByBindii: c.byBindii}
		ev.SetText("/login", "", []byte(c.body))
		ev.SetStatus(c.status)
		ev.SetAnswer(c.answer, c.location)
		if got := ev.Rejected(); got != c.want {
			t.Errorf("%s: rejected %t", name, got)
		}
		if c.want && ev.Guess() == 0 {
			t.Errorf("%s: no guess", name)
		}
	}
}
