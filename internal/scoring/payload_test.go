package scoring

import (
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
