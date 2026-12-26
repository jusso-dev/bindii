package scoring

import (
	"strings"
	"testing"
	"time"
)

// Which passwords that were not refused with an error look like guesses.
func TestGuesses(t *testing.T) {
	const page, json = "text/html; charset=utf-8", "application/json"
	const no, guess, spray = 0, 1, 2
	type sent struct {
		body string
		want int
	}
	for name, c := range map[string]struct {
		method, path, contentType string
		status                    int
		answer                    string
		byBindii                  bool
		sent                      []sent
	}{
		"other passwords for a user": {"POST", "/wp-login.php", asForm, 200, page, false, []sent{
			{"log=cook&pwd=kettle", no}, {"log=cook&pwd=teapot", guess}, {"log=cook&pwd=saucer", guess}, {"log=cook&pwd=teapot", no},
		}},
		"sent back to the form": {"POST", "/enter", asForm, 302, "", false, []sent{
			{"email=a@example.com&password=summer", no}, {"email=a@example.com&password=winter", guess}, {"email=A@Example.com&password=autumn", guess},
		}},
		"other users for a password, and the form again": {"POST", "/enter", asForm, 200, page, false, []sent{
			{"email=a@example.com&password=summer", no}, {"email=b@example.com&password=summer", spray}, {"email=c@example.com&password=summer", spray},
			{"email=c@example.com&password=summer", no}, {"email=c@example.com&password=winter", guess},
		}},
		"a class with the password that all get first": {"POST", "/enter", asForm, 302, page, false, []sent{
			{"email=a@example.com&password=summer", no}, {"email=b@example.com&password=summer", no}, {"email=c@example.com&password=summer", no},
		}},
		"the same with data": {"POST", "/api/login", json, 200, json, false, []sent{
			{`{"user":"ann","password":"summer"}`, no}, {`{"user":"ben","password":"summer"}`, no},
		}},
		"a class signs in": {"POST", "/login", asForm, 303, "", false, []sent{
			{"user=ann&password=kettle", no}, {"user=ben&password=teapot", no}, {"user=cat&password=saucer", no},
		}},
		"typing": {"POST", "/signup/check", asForm, 200, json, false, []sent{
			{"email=a@example.com&password=kett", no}, {"email=a@example.com&password=kettl", no}, {"email=a@example.com&password=kettle", no},
			{"email=a@example.com&password=kettle12", no}, {"email=a@example.com&password=kettle1", no}, {"email=a@example.com&password=kettl", no},
			{"email=a@example.com&password=kettler", guess}, {"email=a@example.com&password=kettlers", no}, {"email=b@example.com&password=kettlers", no},
			{"email=a@example.com&password=teapot", guess},
		}},
		"typing a long one, with spaces": {"POST", "/signup/check", asForm, 200, json, false, []sent{
			{"user=a&password=correct+horse+battery", no}, {"user=a&password=correct+horse+battery+s", no}, {"user=a&password=correct+horse+battery+st", no},
			{"user=a&password=correct, horse, battery", guess}, {"user=a&password=correct, horse, battery s", no},
		}},
		"made shorter, and longer again": {"POST", "/login", asForm, 200, json, false, []sent{
			{"user=cook&password=Company1", no}, {"user=cook&password=Company", no}, {"user=cook&password=Company2", guess},
		}},
		"both at once": {"POST", "/login", asForm, 200, page, false, []sent{
			{"user=ann&password=summer", no}, {"user=ben&password=winter", no}, {"user=ann&password=winter", guess},
		}},
		"typing it twice": {"POST", "/signup/check", asForm, 200, json, false, []sent{
			{"user=a&password=kettle12&again_password=", no}, {"user=a&password=kettle12&again_password=ke", no}, {"user=a&password=kettle12&again_password=kettl", no},
			{"user=a&password=kettle12&again_password=kettle12", no},
		}},
		"the start of a list of guesses before each": {"POST", "/login", asForm, 200, page, false, []sent{
			{"user=cook&password=Comp", no}, {"user=cook&password=Company1", no}, {"user=cook&password=Comp", no}, {"user=cook&password=Company2", guess},
			{"user=cook&password=Zeppelin", guess}, {"user=cook&password=Comp", no}, {"user=cook&password=Company3", guess},
		}},
		"a password that begins like that of somebody else": {"POST", "/login", asForm, 200, page, false, []sent{
			{"user=ann&password=kett", no}, {"user=ben&password=kettle", no}, {"user=ben&password=saucer", guess},
			{"user=ann&password=sauc", guess}, {"user=ben&password=saucier", guess},
		}},
		"the user after the password": {"POST", "/api/login", json, 200, json, false, []sent{
			{`{"password":"kettle","user":"cook","at":"noon"}`, no}, {`{"password":"teapot","user":"cook","at":"one"}`, guess},
		}},
		"another field with a user name, new each time": {"POST", "/login", asForm, 200, page, false, []sent{
			{"log=cook&user2=ann&pwd=kettle", no}, {"log=cook&user2=ben&pwd=teapot", guess}, {"user2=cat&log=cook&pwd=saucer", guess},
		}},
		"a lot of them": {"POST", "/login", asForm, 200, page, false, []sent{
			{"u1user=a1&u2user=a2&u3user=a3&u4user=a4&u5user=a5&log=cook&pwd=kettle", no}, {"u1user=b1&u2user=b2&u3user=b3&u4user=b4&u5user=b5&log=cook&pwd=teapot", guess},
		}},
		"a name and an address for the same person": {"POST", "/signup", asForm, 200, page, false, []sent{
			{"username=ann&email=ann@example.com&password=kettle", no}, {"username=ben&email=ben@example.com&password=teapot", no},
		}},
		"an account that all share": {"POST", "/signin", asForm, 302, "", false, []sent{
			{"account=acme&username=ann&password=kettle", no}, {"account=acme&username=ben&password=teapot", no},
		}},
		"an account alone": {"POST", "/signin", asForm, 302, "", false, []sent{{"account=cook&password=kettle", no}, {"account=cook&password=teapot", guess}}},
		"a box to stay signed in, and a button": {"POST", "/confirm", asForm, 200, page, false, []sent{
			{"user[remember_me]=0&password=kettle&login=Sign+In", no}, {"user[remember_me]=0&password=teapot&login=Sign+In", no},
			{"autologin=on&password=saucer&login=Anmelden", no}, {"autologin=on&password=filter&login=Anmelden", no},
		}},
		"the user name in the place of the button": {"POST", "/login", asForm, 200, page, false, []sent{{"password=kettle&login=cook", no}, {"password=teapot&login=cook", guess}}},
		"a code after the password": {"POST", "/login", asForm, 302, "", false, []sent{
			{"email=ann@example.com&password=kettle", no}, {"email=ann@example.com&code=471100", no}, {"email=ann@example.com&password=kettle&otp=471101", no},
			{"email=ann@example.com&password=kettle&otp=471102", no},
		}},
		"the password twice, then once": {"POST", "/register", asForm, 302, "", false, []sent{
			{"email=ann@example.com&password=kettle&password_confirmation=kettle", no}, {"email=ann@example.com&password=kettle", no},
		}},
		"a terminal":     {"POST", "/clock", asForm, 302, "", false, []sent{{"account=acme&pin=4711", no}, {"account=acme&pin=4712", no}, {"account=acme&pin=4713", no}}},
		"without a name": {"POST", "/door", asForm, 302, "", false, []sent{{"password=kettle", no}, {"password=teapot", no}}},
		"a list that is searched, with a filled-in box to sign in": {"POST", "/users.aspx", asForm, 200, page, false, []sent{
			{"txtUser=cook&txtPassword=teapot&FindUser=ann", no}, {"txtUser=cook&txtPassword=teapot&FindUser=ben", no},
			{"txtUser=dora&txtPassword=kettle&FindUser=", no}, {"txtUser=dora&txtPassword=kettle&FindUser=ann", no}, {"txtUser=dora&txtPassword=saucer&FindUser=ann", guess},
		}},
		"data for a program that signs in": {"POST", "/api/login", json, 200, json, false, []sent{
			{`{"user":"cook","password":"kettle"}`, no}, {`{"user":"cook","password":"teapot"}`, guess},
		}},
		"entries of a password manager": {"POST", "/api/entries", json, 201, json, false, []sent{
			{`{"username":"cook","password":"kettle"}`, no}, {`{"username":"cook","password":"teapot"}`, no},
		}},
		"an error":           {"POST", "/login", asForm, 401, page, false, []sent{{"user=cook&password=kettle", no}, {"user=cook&password=teapot", no}}},
		"not changed":        {"POST", "/login", asForm, 304, "", false, []sent{{"user=cook&password=kettle", no}, {"user=cook&password=teapot", no}}},
		"a page":             {"GET", "/login", asForm, 200, page, false, []sent{{"user=cook&password=kettle", no}, {"user=cook&password=teapot", no}}},
		"answered by Bindii": {"POST", "/login", asForm, 200, page, true, []sent{{"user=cook&password=kettle", no}, {"user=cook&password=teapot", no}}},
	} {
		var g Guesses
		for i, s := range c.sent {
			ev := &Event{Method: c.method, ContentType: c.contentType, ByBindii: c.byBindii}
			ev.SetText(c.path, "", []byte(s.body))
			ev.SetStatus(c.status)
			ev.SetAnswer(c.answer)
			got := no
			if again, sprayed := g.Note(ev); again && sprayed {
				t.Errorf("%s, %d: both", name, i)
			} else if again {
				got = guess
			} else if sprayed {
				got = spray
			}
			if got != s.want {
				t.Errorf("%s, %d (%s): %d, want %d", name, i, s.body, got, s.want)
			}
		}
	}
	// It remembers the latest eight.
	var g Guesses
	for i := range 9 {
		ev := &Event{Method: "POST", ContentType: asForm}
		ev.SetText("/login", "", []byte("user="+strings.Repeat("a", i+1)+"&password=teapot"+strings.Repeat("b", i+1)+"c"))
		ev.SetStatus(200)
		g.Note(ev)
	}
	for user, want := range map[string]bool{"a": false, "aa": true} {
		ev, h := &Event{Method: "POST", ContentType: asForm}, g
		ev.SetText("/login", "", []byte("user="+user+"&password=another"))
		ev.SetStatus(200)
		if got, _ := h.Note(ev); got != want {
			t.Errorf("another password for %q: %t", user, got)
		}
	}
}

func TestUserNames(t *testing.T) {
	for name, want := range map[string]fieldKind{
		"user": fieldUser, "username": fieldUser, "user_name": fieldUser, "userName": fieldUser, "USERNAME": fieldUser, "txtUserName": fieldUser,
		"user[login]": fieldUser, "user%5Blogin%5D": fieldOther, "log": fieldUser, "user_login": fieldUser, "email": fieldUser, "e-mail": fieldUser,
		"emailAddress": fieldUser, "j_username": fieldUser, "pma_username": fieldUser, "loginfmt": fieldUser, "userID": fieldUser, "user2": fieldUser,
		"ctl00$Main$UserName": fieldUser, "identifier": fieldUser, "benutzername": fieldUser, "username_field": fieldUser,
		"account": fieldMaybeUser, "id": fieldMaybeUser, "customer_number": fieldMaybeUser, "phone": fieldMaybeUser, "name": fieldMaybeUser, "client_id": fieldMaybeUser,
		"user[remember_me]": fieldOther, "remember": fieldOther, "userType": fieldOther, "user_agent": fieldOther, "blog": fieldOther, "catalog": fieldOther,
		"": fieldOther, "q": fieldOther, "123": fieldOther, "address": fieldOther,
	} {
		if got := userKind(name); got != want {
			t.Errorf("%q: %d, want %d", name, got, want)
		}
	}
}

func TestSecretNames(t *testing.T) {
	for name, want := range map[string][2]bool{ // anywhere, and where a code is one that somebody has to know
		"password": {true, true}, "newPassword": {true, true}, "user[password]": {true, true}, "pin": {true, true}, "userPin": {true, true},
		"otp_attempt": {true, true}, "cvv": {true, true}, "cardNumber": {true, true}, "smsCode": {false, true}, "code": {false, true},
		"token": {false, true}, "mfaToken": {false, true}, "verificationToken": {false, true}, "client_secret": {false, true},
		"logintoken": {}, "session_code": {}, "csrf_token": {}, "authenticity_token": {}, "csrfmiddlewaretoken": {}, "__RequestVerificationToken": {}, "captcha_code": {},
		"push_token": {}, "session_token": {}, "pinned": {}, "spinner": {}, "user": {}, "": {}, "barcode": {false, true},
	} {
		secret := func(codes bool) bool { k := kindOf(name, codes); return k == fieldPassword || k == fieldCode }
		if got := [2]bool{secret(false), secret(true)}; got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

func TestKindsOfSecrets(t *testing.T) {
	for name, want := range map[string]fieldKind{
		"password": fieldPassword, "pwd": fieldPassword, "pass": fieldPassword, "user[pass]": fieldPassword, "userPw": fieldPassword, "passphrase": fieldPassword,
		"passcode": fieldCode, "pin": fieldCode, "otp_attempt": fieldCode, "cvv": fieldCode, "cardNumber": fieldCode, "smsCode": fieldCode,
	} {
		if got := kindOf(name, true); got != want {
			t.Errorf("%q: %d, want %d", name, got, want)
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
		"in the middle, refused":              {func(p string) string { return form(1200, 600, p) }, 401, false, true},
		"in the middle, 200":                  {func(p string) string { return form(1200, 600, p) }, 200, false, true},
		"in the middle of a lot":              {func(p string) string { return form(30000, 30000, p) }, 200, false, true},
		"not there":                           {func(string) string { return strings.Repeat("a=b&", 3000) }, 401, false, false},
		"after what is known":                 {func(string) string { return strings.Repeat("a=b&", 16000) }, 401, true, true},
		"the same, but no sign-in":            {func(string) string { return strings.Repeat("a=b&", 16000) }, 200, true, false},
		"an error of the server":              {func(p string) string { return form(1200, 600, p) }, 500, false, false},
		"after another one":                   {func(p string) string { return "pass=aaaa&" + form(1200, 600, p) }, 401, false, true},
		"after a lot of them":                 {func(p string) string { return strings.Repeat("pass=aaaa&", 3000) + form(1200, 600, p) }, 200, false, true},
		"after another one and what is known": {func(string) string { return "pass=aaaa&" + strings.Repeat("a=b&", 16000) }, 401, true, true},
		"after more than is searched":         {func(p string) string { return form(70000, 600, p) }, 401, false, true},
	} {
		event := func(password string, at int64) *Event {
			ev := &Event{Method: "POST", ContentType: asForm, Time: time.Unix(at, 0)}
			body := []byte(c.body(password))
			ev.SetText("/login", "", body)
			ev.SetStatus(c.status)
			ev.SearchGuess("", body, c.cut)
			again := *ev
			if again.SearchGuess("", body, c.cut); again.PayloadID() != ev.PayloadID() || again.credentials != ev.credentials {
				t.Errorf("%s: it is something else the second time", name)
			}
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

// Thousands of fields for a password cost no more than anything else that long.
func TestSearchGuessCostIsBounded(t *testing.T) {
	body := []byte(strings.Repeat("a=1&", 6000) + "pwd=x&" + strings.Repeat("pass=1&b=2&", 3500))
	ev := &Event{Method: "POST", ContentType: asForm}
	ev.SetText("/login", "", body)
	ev.SetStatus(401)
	if n := testing.AllocsPerRun(5, func() {
		again := *ev
		again.SearchGuess("", body, false)
	}); n > 200 {
		t.Errorf("%.0f allocations for %d bytes", n, len(body))
	}
}
