package scoring

import (
	"fmt"
	"net/http"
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
		f.Add("/login", "next=/&id=7", body, asForm, "text/html", uint16(401))
		f.Add("/api/unlock/4711", body, "", "application/json", "", uint16(200))
	}
	f.Add("0", "0", "\x000\x000", "0", "", uint16(253))
	f.Fuzz(func(t *testing.T, path, query, body, contentType, answer string, status uint16) {
		event := func(body string) *Event {
			ev := &Event{Method: "POST", ContentType: contentType}
			ev.SetText(path, query, []byte(body))
			ev.SetStatus(int(status))
			ev.SearchGuess(query, []byte(body), status%2 == 0)
			ev.SetAnswer(answer, "")
			_ = ev.Rejected()
			return ev
		}
		ev := event(body)
		if ev.PayloadID().Change(event(body).PayloadID()) != Same {
			t.Errorf("%q differs from itself", body)
		}
		if ev.PayloadHash == event(body+"'").PayloadHash && !ev.passed && !ev.basicRefused() {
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
		"user=cook&pin=4711":                                     "user:cook pin:4711",
		`{"user":"cook","pin": 4711}`:                            "user:cook pin:4711",
		`{"otp":["4","7","1"],"at":"noon"}`:                      "otp:4 otp:7 otp:1 at:noon",
		`{"otp":[4,7],"tags":["a", "b"]}`:                        "otp:4 otp:7 tags:a tags:b",
		"<l><user>cook</user><pin>4711</pin></l>":                "user:cook pin:4711",
		`<pin nonce="">4711</pin>`:                               "",
		"{\"x\":\"form-data\",\"name\":\"zz\",\n\n\"pin\":4711}": "x:form-data name:zz pin:4711",
		"pin 4711":                              "",
		`{"token":"48213:ab:cd","user":"cook"}`: "token:48213 token:ab token:cd user:cook", "x=pin=4711&pin=1234": "x:pin x:4711 pin:1234", "{a:1,pin:4711}": "a:1 a:pin pin:4711",
		"password=ab/cd,ef;gh&user=cook":                              "password:ab password:cd password:ef password:gh user:cook",
		`{"password":"ab/(cd)","user":"cook"}`:                        "password:ab password:cd user:cook",
		"<pin>47/11</pin><user>cook</user>":                           "pin:47 pin:11 user:cook",
		"--x\r\nContent-Disposition: form-data; name=\"pin\"\n\n4711": "pin:4711",
		parts: "filename:a.jpg Content-Type:image Content-Type:jpeg photo:tea photo:leaves note:black note:or note:green",
	} {
		words, _ := tokens(text)
		f := fields{parts: strings.HasPrefix(text, "--")}
		var got []string
		for _, w := range words {
			if name := f.next(w); name != "" {
				v := name + ":" + w.text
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

// Only a part of a form that names a file is one. Many applications read the
// others as fields, whatever else is in their head.
func TestWhatIsAFile(t *testing.T) {
	const part = "--b\r\nContent-Disposition: form-data; name=\"id\"%s\r\n%s\r\n1' union select %s\r\n--b--\r\n"
	for _, c := range []struct {
		disposition, head string
		file              bool
	}{
		{"", "", false}, {`; filename="a.sql"`, "Content-Type: text/plain\r\n", true}, {`; filename="a b.sql"`, "Content-Type: text/plain\r\n", true},
		{`; filename="a.sql"`, "Content-Length: 40\r\nContent-Type: text/plain\r\n", true},
		// PHP, busboy, formidable or Starlette read these as fields.
		{`; filename="a.sql"`, "", false}, {"; filename=a.sql", "Content-Type: text/plain\r\n", false}, {`; filename ="a.sql"`, "Content-Type: text/plain\r\n", false},
		{`; x='; filename="y"; z='`, "Content-Type: text/plain\r\n", false}, {`; x="\\"; filename=y`, "Content-Type: text/plain\r\n", false},
		{`; filename="a.sql"`, "Content-Type: text/plain\r\nX-Y: z\r\n", false}, {`; filename="a.sql"`, "Content-Type: text/plain\r\nContent-Type: a/b\r\n", false},
		{`; filename=""`, "", false}, {`; filename=""`, "Content-Type: text/plain\r\n", false}, {"; filename*=x", "", false}, {"; filename", "", false},
		{"; filename=", "", false}, {"", "X: filename=a.sql\r\n", false}, {"", "X-Name: filename\r\n", false}, {`; x="filename"`, "", false},
		{`; x="; filename=y"`, "", false}, {`; x="a\"; filename=y"`, "", false}, {"", "X-Y: form-data; filename=y\r\n", false},
		{"", "Content-Disposition: form-data; filename=y\r\n", false}, {`; filename="a.sql"`, "Content-Disposition: form-data; name=\"id\"\r\n", false},
		{";\r\n filename=y", "", false}, {`; filename*=utf-8''a.sql`, "", false},
	} {
		sig := func(sql string) uint64 {
			ev := &Event{Method: "POST", ContentType: "multipart/form-data"}
			ev.SetHeaders(http.Header{"Content-Type": {"multipart/form-data; boundary=b"}})
			ev.SetText("/items", "", fmt.Appendf(nil, part, c.disposition, c.head, sql))
			return ev.PayloadSig
		}
		if got := sig("kettle from teapot") == sig("mug,saucer from filter where beans"); got != c.file {
			t.Errorf("%q, %q: a file %t", c.disposition, c.head, got)
		}
	}
}
