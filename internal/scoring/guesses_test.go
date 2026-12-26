package scoring

import (
	"strings"
	"testing"
	"time"
)

// Which of the credentials that were not refused with an error look like guesses.
func TestGuesses(t *testing.T) {
	type sent struct {
		body  string
		guess bool
	}
	for name, c := range map[string]struct {
		method, path, contentType string
		status                    int
		byBindii                  bool
		sent                      []sent
	}{
		"other passwords for a user": {"POST", "/wp-login.php", asForm, 200, false, []sent{
			{"log=cook&pwd=kettle", false}, {"log=cook&pwd=teapot", true}, {"log=cook&pwd=saucer", true}, {"log=cook&pwd=teapot", false},
		}},
		"other users for a password": {"POST", "/enter", asForm, 302, false, []sent{
			{"email=a@example.com&password=summer", false}, {"email=b@example.com&password=summer", true}, {"email=c@example.com&password=summer", true},
		}},
		"a class signs in": {"POST", "/login", asForm, 303, false, []sent{
			{"user=ann&password=kettle", false}, {"user=ben&password=teapot", false}, {"user=cat&password=saucer", false},
		}},
		"typing": {"POST", "/signup/check", asForm, 200, false, []sent{
			{"email=a@example.com&password=kett", false}, {"email=a@example.com&password=kettl", false}, {"email=a@example.com&password=kettle", false},
			{"email=a@example.com&password=kettle12", false}, {"email=b@example.com&password=kettle12", true}, {"email=a@example.com&password=teapot", true},
		}},
		"a password that begins like that of somebody else": {"POST", "/login", asForm, 200, false, []sent{
			{"user=ann&password=kett", false}, {"user=ben&password=kettle", false}, {"user=ben&password=saucer", true},
		}},
		"the user after the password": {"POST", "/api/login", "application/json", 200, false, []sent{
			{`{"password":"kettle","user":"cook","at":"noon"}`, false}, {`{"password":"teapot","user":"cook","at":"one"}`, true},
		}},
		"a terminal": {"POST", "/clock", asForm, 302, false, []sent{{"pin=4711", false}, {"pin=4712", false}, {"pin=4713", false}}},
		"a list that is searched, with a filled-in box to sign in": {"POST", "/users.aspx", asForm, 200, false, []sent{
			{"txtUser=cook&txtPassword=teapot&FindUser=ann", false}, {"txtUser=cook&txtPassword=teapot&FindUser=ben", false},
		}},
		"data for a program that signs in": {"POST", "/api/login", "application/json", 200, false, []sent{
			{`{"user":"cook","password":"kettle"}`, false}, {`{"user":"cook","password":"teapot"}`, true},
		}},
		"entries of a password manager": {"POST", "/api/entries", "application/json", 201, false, []sent{
			{`{"username":"cook","password":"kettle"}`, false}, {`{"username":"cook","password":"teapot"}`, false},
		}},
		"an error":           {"POST", "/login", asForm, 401, false, []sent{{"user=cook&password=kettle", false}, {"user=cook&password=teapot", false}}},
		"not changed":        {"POST", "/login", asForm, 304, false, []sent{{"user=cook&password=kettle", false}, {"user=cook&password=teapot", false}}},
		"a page":             {"GET", "/login", asForm, 200, false, []sent{{"user=cook&password=kettle", false}, {"user=cook&password=teapot", false}}},
		"answered by Bindii": {"POST", "/login", asForm, 200, true, []sent{{"user=cook&password=kettle", false}, {"user=cook&password=teapot", false}}},
	} {
		var g Guesses
		for i, s := range c.sent {
			ev := &Event{Method: c.method, ContentType: c.contentType, ByBindii: c.byBindii}
			ev.SetText(c.path, "", []byte(s.body))
			ev.SetStatus(c.status)
			if got := g.Refused(ev); got != s.guess {
				t.Errorf("%s, %d (%s): guess %t", name, i, s.body, got)
			}
		}
	}
	// It remembers the latest eight.
	var g Guesses
	for i := range 9 {
		ev := &Event{Method: "POST", ContentType: asForm}
		ev.SetText("/login", "", []byte("user="+strings.Repeat("a", i+1)+"&password=teapot"+strings.Repeat("b", i+1)+"c"))
		ev.SetStatus(200)
		g.Refused(ev)
	}
	for user, want := range map[string]bool{"a": false, "aa": true} {
		ev, h := &Event{Method: "POST", ContentType: asForm}, g
		ev.SetText("/login", "", []byte("user="+user+"&password=another"))
		ev.SetStatus(200)
		if got := h.Refused(ev); got != want {
			t.Errorf("another password for %q: %t", user, got)
		}
	}
}

func TestSecretNames(t *testing.T) {
	for name, want := range map[string][2]bool{ // anywhere, and where a code is one that somebody has to know
		"password": {true, true}, "newPassword": {true, true}, "user[password]": {true, true}, "pin": {true, true}, "userPin": {true, true},
		"otp_attempt": {true, true}, "cvv": {true, true}, "cardNumber": {true, true}, "smsCode": {false, true}, "code": {false, true},
		"token": {false, true}, "mfaToken": {false, true}, "verificationToken": {false, true}, "client_secret": {false, true},
		"csrf_token": {}, "authenticity_token": {}, "csrfmiddlewaretoken": {}, "__RequestVerificationToken": {}, "captcha_code": {},
		"push_token": {}, "session_token": {}, "pinned": {}, "spinner": {}, "user": {}, "": {}, "barcode": {false, true},
	} {
		if got := [2]bool{isSecret(name, false), isSecret(name, true)}; got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

func TestPathsToSignIn(t *testing.T) {
	for path, want := range map[string]bool{
		"/login": true, "/wp-login.php": true, "/Account/LogOn": true, "/log-in": true, "/users/sign_in": true, "/sign-in": true, "/signin": true,
		"/oauth/token": true, "/authenticate": true, "/authorize": true, "/api/sessions": true, "/sso/start": true, "/api/otp": true, "/totp": true, "/2fa": true,
		"/authors/12": false, "/lessons": false, "/accessories": false, "/designing-kitchens": false, "/blog-index": false, "/hotpot": false, "/": false,
	} {
		if got := signIn.MatchString(path); got != want {
			t.Errorf("%s: %t", path, got)
		}
	}
}

// A long request is searched once the answer says something about a password.
func TestSearchGuess(t *testing.T) {
	form := func(before, after int, password string) string {
		return strings.Repeat("a=b&", before/4) + "log=cook&pwd=" + password + "&z=" + strings.Repeat("c", after)
	}
	for name, c := range map[string]struct {
		body   func(password string) string
		status int
		cut    bool
		want   bool
	}{
		"in the middle, refused":   {func(p string) string { return form(1200, 600, p) }, 401, false, true},
		"in the middle, 200":       {func(p string) string { return form(1200, 600, p) }, 200, false, true},
		"in the middle of a lot":   {func(p string) string { return form(30000, 30000, p) }, 200, false, true},
		"not there":                {func(string) string { return strings.Repeat("a=b&", 3000) }, 401, false, false},
		"after what is known":      {func(string) string { return strings.Repeat("a=b&", 16000) }, 401, true, true},
		"the same, but no sign-in": {func(string) string { return strings.Repeat("a=b&", 16000) }, 200, true, false},
		"an error of the server":   {func(p string) string { return form(1200, 600, p) }, 500, false, false},
	} {
		event := func(password string, at int64) *Event {
			ev := &Event{Method: "POST", ContentType: asForm, Time: time.Unix(at, 0)}
			body := []byte(c.body(password))
			ev.SetText("/login", "", body)
			ev.SetStatus(c.status)
			ev.SearchGuess("", body, c.cut)
			return ev
		}
		a, b := event("kettle", 1), event("teapot", 2)
		if got := a.Guess() != 0 && a.PayloadID().Change(b.PayloadID()) == Different; got != c.want {
			t.Errorf("%s: seen %t", name, got)
		}
		if c.cut && !c.want && a.PayloadID().Change(b.PayloadID()) != Same {
			t.Errorf("%s: the same request differs", name)
		}
	}
	// What is on a card has three digits, but the pin of a connector has fewer
	// than a code.
	for body, want := range map[string]bool{`{"cvv":"123"}`: true, `{"pin":17}`: false, `{"pin":471}`: false, `{"pin":4711}`: true} {
		ev := &Event{Method: "POST", ContentType: "application/json"}
		ev.SetText("/pay", "", []byte(body))
		if ev.SetStatus(402); (ev.Guess() != 0) != want {
			t.Errorf("%s: guess %t", body, !want)
		}
	}
}
