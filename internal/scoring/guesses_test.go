package scoring

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Which passwords that were not refused with an error look like guesses.
func TestGuesses(t *testing.T) {
	const page, json = "text/html; charset=utf-8", "application/json"
	const no, spray, perhaps, guess = NoGuess, Sprayed, PerhapsGuess, Guess
	type sent struct {
		body string
		want Verdict
	}
	for name, c := range map[string]struct {
		method, path, contentType string
		status                    int
		answer                    string // the type of the answer, or where it sends the visitor
		byBindii                  bool
		sent                      []sent
	}{
		"other passwords for a user": {"POST", "/wp-login.php", asForm, 200, page, false, []sent{
			{"log=cook&pwd=kettle", no}, {"log=cook&pwd=teapot", guess}, {"log=cook&pwd=saucer", guess}, {"log=cook&pwd=teapot", no},
		}},
		"sent back to the form": {"POST", "/enter", asForm, 302, "https://shop.example/enter", false, []sent{
			{"email=a@example.com&password=summer", no}, {"email=a@example.com&password=winter", guess}, {"email=A@Example.com&password=autumn", guess},
		}},
		"other users for a password, and the form again": {"POST", "/enter", asForm, 200, page, false, []sent{
			{"email=a@example.com&password=summer", no}, {"email=b@example.com&password=summer", spray}, {"email=c@example.com&password=summer", spray},
			{"email=c@example.com&password=summer", no}, {"email=c@example.com&password=winter", guess},
		}},
		"sent back with an error": {"POST", "/api/auth/callback/credentials", asForm, 302, "/start?error=CredentialsSignin", false, []sent{
			{"username=cook&password=summer", no}, {"username=cook&password=winter", guess},
		}},
		"sent to the page to sign in": {"POST", "/session", asForm, 302, "/account/log-in", false, []sent{{"username=cook&password=summer", no}, {"username=cook&password=winter", guess}}},
		"sent on to another page": {"POST", "/login", asForm, 303, "/dashboard?from=login", false, []sent{
			{"username=cook&password=summer", no}, {"username=cook&password=winter", no}, {"username=cook&password=autumn", no},
		}},
		"sent nowhere": {"POST", "/login", asForm, 302, "", false, []sent{{"username=cook&password=summer", no}, {"username=cook&password=winter", no}}},
		"made-up names before the real one": {"POST", "/wp-login.php", asForm, 200, page, false, []sent{
			{"log=m1&pwd=kettle", no}, {"log=admin&log2=m1&pwd=kettle", no}, {"log=m2&pwd=teapot", no}, {"log=admin&log2=m2&pwd=teapot", perhaps},
		}},
		"the same name in many ways": {"POST", "/wp-login.php", asForm, 200, page, false, []sent{
			{"log=admin&pwd=kettle", no}, {"log=%26k1%3Badmin&pwd=teapot", guess}, {"log=ad%3Cb%3Emin&pwd=saucer", guess}, {"log=+Admin+&pwd=filter", guess}, {"log=ad%2541min&pwd=spoon", guess},
		}},
		"a name of the form (Drupal)": {"POST", "/user/login", asForm, 200, page, false, []sent{
			{"name=ann&pass=kettle&form_build_id=form-a&form_id=user_login_form&op=Log+in", no}, {"name=ben&pass=teapot&form_build_id=form-b&form_id=user_login_form&op=Log+in", no},
			{"name=ben&pass=saucer&form_build_id=form-c&form_id=user_login_form&op=Log+in", guess},
		}},
		"a button in Malay": {"POST", "/my-account", asForm, 302, "/my-account", false, []sent{
			{"username=ann&password=kettle&login=Masuk", no}, {"username=ben&password=teapot&login=Masuk", perhaps}, {"username=ben&password=saucer&login=Masuk", guess},
		}},
		"the name of the form (JSF)": {"POST", "/enter.xhtml", asForm, 200, page, false, []sent{
			{"formLogin=formLogin&formLogin%3Ausername=ann&formLogin%3Apassword=kettle", no}, {"formLogin=formLogin&formLogin%3Ausername=ben&formLogin%3Apassword=teapot", no},
		}},
		"somebody else who is named each time": {"POST", "/register", asForm, 302, "/login", false, []sent{
			{"email=ann@example.com&teacher_email=dora@example.com&password=kettle", no}, {"email=ben@example.com&teacher_email=dora@example.com&password=teapot", perhaps},
		}},
		"more ways to write a name": {"POST", "/wp-login.php", asForm, 200, page, false, []sent{
			{"log=admin&pwd=kettle", no}, {"log=%C3%A1dmin&pwd=teapot", guess}, {"log=admin%3Ck1&pwd=saucer", guess}, {"log=%26k%201%3Badmin&pwd=filter", guess},
		}},
		"MediaWiki": {"POST", "/login", asForm, 200, page, false, []sent{{"wpName=cook&wpPassword=kettle", no}, {"wpName=cook&wpPassword=teapot", guess}}},
		"a button in Russian (WooCommerce)": {"POST", "/my-account", asForm, 200, page, false, []sent{
			{"username=ann&password=kettle&rememberme=forever&login=%D0%92%D0%BE%D0%B9%D1%82%D0%B8", no}, {"username=ben&password=teapot&login=%D0%92%D0%BE%D0%B9%D1%82%D0%B8", no},
		}},
		"a box and no better name (Zabbix)": {"POST", "/index.php", asForm, 200, page, false, []sent{
			{"name=Admin&password=kettle&autologin=1&enter=Sign+in", no}, {"name=Admin&password=teapot&autologin=1&enter=Sign+in", guess},
		}},
		"two who type at the same time": {"POST", "/signup/check", asForm, 200, page, false, []sent{
			{"user=ann&password=kett", no}, {"user=ben&password=sauc", no}, {"user=ann&password=kettl", no}, {"user=ben&password=sauce", no}, {"user=ann&password=kettle", no}, {"user=ben&password=saucer", no},
		}},
		"entries that are imported": {"POST", "/api/login/entries", json, 201, json, false, []sent{
			{`{"username":"cook","password":"kettle"}`, no}, {`{"username":"cook","password":"teapot"}`, no},
		}},
		"a class with the password that all get first": {"POST", "/enter", asForm, 302, "/start", false, []sent{
			{"email=a@example.com&password=summer", no}, {"email=b@example.com&password=summer", no}, {"email=c@example.com&password=summer", no},
		}},
		"the same with data": {"POST", "/api/login", json, 200, json, false, []sent{
			{`{"user":"ann","password":"summer"}`, no}, {`{"user":"ben","password":"summer"}`, no},
		}},
		"a class signs in": {"POST", "/login", asForm, 303, "/login/code", false, []sent{
			{"user=ann&password=kettle", no}, {"user=ben&password=teapot", no}, {"user=cat&password=saucer", no},
		}},
		"typing": {"POST", "/signup/check", asForm, 200, page, false, []sent{
			{"email=a@example.com&password=kett", no}, {"email=a@example.com&password=kettl", no}, {"email=a@example.com&password=kettle", no},
			{"email=a@example.com&password=kettle12", no}, {"email=a@example.com&password=kettle1", no}, {"email=a@example.com&password=kettl", no},
			{"email=a@example.com&password=kettler", guess}, {"email=a@example.com&password=kettlers", no}, {"email=b@example.com&password=kettlers", spray},
			{"email=a@example.com&password=teapot", guess},
		}},
		"typing a long one, with spaces": {"POST", "/signup/check", asForm, 200, page, false, []sent{
			{"user=a&password=correct+horse+battery", no}, {"user=a&password=correct+horse+battery+s", no}, {"user=a&password=correct+horse+battery+st", no},
			{"user=a&password=correct, horse, battery", guess}, {"user=a&password=correct, horse, battery s", no},
		}},
		"made shorter, and longer again": {"POST", "/login", asForm, 200, page, false, []sent{
			{"user=cook&password=Company1", no}, {"user=cook&password=Company", no}, {"user=cook&password=Company2", guess},
		}},
		"both at once": {"POST", "/login", asForm, 200, page, false, []sent{
			{"user=ann&password=summer", no}, {"user=ben&password=winter", no}, {"user=ann&password=winter", guess},
		}},
		"typing it twice": {"POST", "/signup/check", asForm, 200, page, false, []sent{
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
		"the user after the password": {"POST", "/login", asForm, 200, page, false, []sent{
			{"password=kettle&user=cook&at=noon", no}, {"password=teapot&user=cook&at=one", guess},
		}},
		"another field with a user name, new each time": {"POST", "/login", asForm, 200, page, false, []sent{
			{"log=cook&user2=ann&pwd=kettle", no}, {"log=cook&user2=ben&pwd=teapot", perhaps}, {"user2=cat&log=cook&pwd=saucer", perhaps}, {"user2=cat&log=cook&pwd=filter", guess},
		}},
		"passwords with the same start": {"POST", "/login", asForm, 200, page, false, []sent{
			{"user=cook&password=Company/1", no}, {"user=cook&password=Company/2", guess}, {"user=cook&password=Company,3", guess}, {"user=cook&password=Company;4", guess},
		}},
		"a lot of them": {"POST", "/login", asForm, 200, page, false, []sent{
			{"u1user=a1&u2user=a2&u3user=a3&u4user=a4&u5user=a5&log=cook&pwd=kettle", no}, {"u1user=a1&u2user=b2&u3user=b3&u4user=b4&u5user=b5&log=cook&pwd=teapot", perhaps},
		}},
		"a name and an address for the same person": {"POST", "/signup", asForm, 200, page, false, []sent{
			{"username=ann&email=ann@example.com&password=kettle", no}, {"username=ben&email=ben@example.com&password=teapot", no},
		}},
		"an account that all share": {"POST", "/signin", asForm, 200, page, false, []sent{
			{"account=acme&username=ann&password=kettle", no}, {"account=acme&username=ben&password=teapot", no},
		}},
		"an account alone": {"POST", "/signin", asForm, 302, "/signin?failed", false, []sent{{"account=cook&password=kettle", no}, {"account=cook&password=teapot", guess}}},
		"a box to stay signed in, and a button": {"POST", "/confirm", asForm, 200, page, false, []sent{
			{"user[remember_me]=0&password=kettle&login=Sign+In", no}, {"user[remember_me]=0&password=teapot&login=Sign+In", no},
			{"autologin=on&password=saucer&login=Anmelden", no}, {"autologin=on&password=filter&login=Anmelden", no},
		}},
		"the user name in the place of the button": {"POST", "/login", asForm, 200, page, false, []sent{{"password=kettle&login=cook", no}, {"password=teapot&login=cook", guess}}},
		"a code after the password": {"POST", "/login", asForm, 302, "/login", false, []sent{
			{"email=ann@example.com&password=kettle", no}, {"email=ann@example.com&code=471100", no}, {"email=ann@example.com&password=kettle&otp=471101", no},
			{"email=ann@example.com&password=kettle&otp=471102", no},
		}},
		"the password twice, then once": {"POST", "/register", asForm, 302, "/login", false, []sent{
			{"email=ann@example.com&password=kettle&password_confirmation=kettle", no}, {"email=ann@example.com&password=kettle", no},
		}},
		"the number of a page": {"POST", "/confirm", asForm, 200, page, false, []sent{{"id=1&password=kettle", no}, {"id=1&password=teapot", no}}},
		"a terminal":           {"POST", "/clock", asForm, 302, "/clock", false, []sent{{"account=acme&pin=4711", no}, {"account=acme&pin=4712", no}, {"account=acme&pin=4713", no}}},
		"without a name":       {"POST", "/door", asForm, 302, "/door", false, []sent{{"password=kettle", no}, {"password=teapot", no}}},
		"a list that is searched, with a filled-in box to sign in": {"POST", "/users.aspx", asForm, 200, page, false, []sent{
			{"txtUser=cook&txtPassword=teapot&FindUser=ann", no}, {"txtUser=cook&txtPassword=teapot&FindUser=ben", no},
			{"txtUser=dora&txtPassword=kettle&FindUser=", no}, {"txtUser=dora&txtPassword=kettle&FindUser=emil", no}, {"txtUser=dora&txtPassword=saucer&FindUser=emil", guess}, {"txtUser=dora&txtPassword=filter&FindUser=", guess},
		}},
		"data for a program that signs in": {"POST", "/api/login", json, 200, json, false, []sent{
			{`{"user":"cook","password":"kettle"}`, no}, {`{"user":"cook","password":"teapot"}`, no},
		}},
		"entries of a password manager": {"POST", "/api/entries", json, 201, json, false, []sent{
			{`{"username":"cook","password":"kettle"}`, no}, {`{"username":"cook","password":"teapot"}`, no},
		}},
		"an error":           {"POST", "/login", asForm, 401, page, false, []sent{{"user=cook&password=kettle", no}, {"user=cook&password=teapot", no}}},
		"not changed":        {"POST", "/login", asForm, 304, "", false, []sent{{"user=cook&password=kettle", no}, {"user=cook&password=teapot", no}}},
		"another method":     {"GET", "/login", asForm, 200, page, false, []sent{{"user=cook&password=kettle", no}, {"user=cook&password=teapot", guess}}},
		"answered by Bindii": {"POST", "/login", asForm, 200, page, true, []sent{{"user=cook&password=kettle", no}, {"user=cook&password=teapot", no}}},
	} {
		var g Guesses
		for i, s := range c.sent {
			ev := &Event{Method: c.method, ContentType: c.contentType, ByBindii: c.byBindii}
			ev.SetText(c.path, "", []byte(s.body))
			ev.SetStatus(c.status)
			if c.status < 300 {
				ev.SetAnswer(c.answer, "")
			} else {
				ev.SetAnswer(page, c.answer)
			}
			if got := g.Note(ev); got != s.want {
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
	for user, want := range map[string]Verdict{"a": NoGuess, "aa": Guess} {
		ev, h := &Event{Method: "POST", ContentType: asForm}, g
		ev.SetText("/login", "", []byte("user="+user+"&password=another"))
		ev.SetStatus(200)
		ev.SetAnswer("text/html", "")
		if got := h.Note(ev); got != want {
			t.Errorf("another password for %q: %d", user, got)
		}
	}
}

func TestUserNames(t *testing.T) {
	for name, want := range map[string]fieldKind{
		"user": fieldUser, "username": fieldUser, "user_name": fieldUser, "userName": fieldUser, "USERNAME": fieldUser, "txtUserName": fieldUser,
		"user[login]": fieldUser, "user%5Blogin%5D": fieldOther, "log": fieldUser, "user_login": fieldUser, "email": fieldUser, "e-mail": fieldUser,
		"emailAddress": fieldUser, "j_username": fieldUser, "pma_username": fieldUser, "loginfmt": fieldUser, "userID": fieldUser, "user2": fieldUser,
		"ctl00$Main$UserName": fieldUser, "identifier": fieldUser, "benutzername": fieldUser, "username_field": fieldUser,
		"account": fieldMaybeUser, "id": fieldMaybeUser, "customer_number": fieldMaybeUser, "accountName": fieldMaybeUser, "form_id": fieldOther, "form_build_id": fieldOther, "first_name": fieldOther, "session_id": fieldOther, "phone": fieldMaybeUser, "name": fieldMaybeUser, "client_id": fieldOther, "wpName": fieldUser, "usernamefld": fieldUser,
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
		"push_token": {}, "session_token": {}, "pinned": {}, "spinner": {}, "user": {}, "": {}, "barcode": {}, "postalCode": {}, "zip_code": {}, "countryCode": {}, "voucherCode": {false, true},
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
		"/oauth/token": true, "/authenticate": true, "/authorize": true, "/api/sessions": true, "/sso/start": true, "/api/otp": true, "/totp": true, "/2fa": true, "/shop/j_security_check": true,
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

// Where a redirect after a form to sign in says that it went wrong.
func TestLeadsBack(t *testing.T) {
	for _, c := range []struct {
		path, referer, location string
		want                    bool
	}{
		{"/enter", "", "/enter", true}, {"/enter", "", "https://shop.example/Enter/?next=%2F", false}, {"/enter", "", "https://shop.example/enter?next=%2F", true},
		{"/enter", "", "?again=1", true}, {"/enter", "", "/start?error=1", true}, {"/enter", "", "/start?msg=invalid_login", true}, {"/enter", "", "/login", true},
		{"/enter", "", "/users/sign_in", true}, {"/enter", "", "/wrong-password", true},
		{"/enter", "https://shop.example/basket?step=2", "/basket?step=2", true}, {"/enter", "https://shop.example/basket?step=2", "/basket?step=3", false},
		{"/enter", "", "/", false}, {"/enter", "", "/dashboard", false}, {"/enter", "", "/blog/index", false}, {"/enter", "", "/terror/films", false},
		{"/enter", "", "", false}, {"/enter", "", "http://[::1", false}, {"/enter", "", "/author/ann", false},
	} {
		for status, redirect := range map[int]bool{301: true, 302: true, 303: true, 200: false, 201: false, 304: false, 307: false} {
			ev := &Event{Method: "POST", ContentType: asForm}
			ev.SetHeaders(http.Header{"Referer": {c.referer}})
			ev.SetText(c.path, "", []byte("user=cook&password=kettle"))
			ev.SetStatus(status)
			ev.SetAnswer("text/plain", c.location)
			if ev.sentBack != (c.want && redirect) {
				t.Errorf("%s from %q to %q with %d: %t", c.path, c.referer, c.location, status, ev.sentBack)
			}
		}
	}
}

// Whoever signs in is named where the password is. What the address says may be
// the same for all.
func TestUserInTheAddress(t *testing.T) {
	note := func(g *Guesses, query, body string) Verdict {
		ev := &Event{Method: "POST", ContentType: asForm, Host: "id.example"}
		ev.SetText("/login", query, []byte(body))
		ev.SetStatus(200)
		ev.SetAnswer("text/html", "")
		return g.Note(ev)
	}
	var g Guesses
	for i, c := range []struct {
		query, body string
		want        Verdict
	}{
		{"username=portal&client_id=lms", "username=ann&password=kettle", NoGuess}, {"username=portal&client_id=lms", "username=ben&password=teapot", NoGuess},
		{"client_id=lms", "password=saucer", NoGuess}, {"client_id=lms", "password=filter", NoGuess},
		{"username=cook", "password=spoon", NoGuess}, {"username=cook", "password=sugar", Guess},
		{"username=cook&password=beans", "", Guess},
	} {
		if got := note(&g, c.query, c.body); got != c.want {
			t.Errorf("%d: %d, want %d", i, got, c.want)
		}
	}
	for location, want := range map[string]bool{
		"https://lms.example/auth/oidc?code=1": false, "https://id.example/login?again": true, "https://ID.example:443/login": true, "https://lms.example/start?error=1": true,
	} {
		ev := &Event{Method: "POST", ContentType: asForm, Host: "id.example"}
		ev.SetText("/enter", "", []byte("username=ann&password=kettle"))
		ev.SetStatus(302)
		if ev.SetAnswer("", location); ev.sentBack != want {
			t.Errorf("%s: %t", location, ev.sentBack)
		}
	}
}

// Whatever else is in a form, as long as it is the same each time, another
// password for the same user is a guess, and the same one again is none.
func FuzzGuesses(f *testing.F) {
	for _, junk := range []string{"", "a=b&c=d", "form_id=login&op=Log+in", "user2=ann&email=b%40example.com", "pass=aaaa&otp=1234", `{"x":"`, "--b\r\n", "%", "log=x&login=1", strings.Repeat("a=b&", 400), "=&=&[]", "x=\x00\n<pwd>", "autologin=1&id=7", "\x000\x00", "\xff\xfe"} {
		f.Add(junk, "", "/", "q=1", "x=1")
		f.Add("", junk, "/login", "", "id=1' or 1=1")
	}
	f.Fuzz(func(t *testing.T, before, after, location, query, cookie string) {
		if len(before)+len(after)+len(query) > 8<<10 {
			return
		}
		var g Guesses
		note := func(password string) Verdict {
			ev := &Event{Method: "POST", ContentType: asForm, Host: "shop.example"}
			ev.SetHeaders(http.Header{"Cookie": {cookie}, "Referer": {location}})
			body := []byte(before + "&log=cook&pwd=" + password + "&" + after)
			ev.SetText("/enter", query, body)
			ev.SetStatus(200)
			ev.SearchGuess(query, body, false)
			ev.SetAnswer("text/html", location)
			return g.Note(ev)
		}
		if got := note("kettle-kettle-kettle"); got != NoGuess {
			t.Errorf("the first password: %d", got)
		}
		if got := note("teapot-teapot-teapot"); got != Guess {
			t.Errorf("another password between %q and %q: %d", before, after, got)
		}
		if got := note("teapot-teapot-teapot"); got != NoGuess {
			t.Errorf("the same password again: %d", got)
		}
		back := &Event{Method: "POST", ContentType: asForm}
		back.SetText("/enter", "", []byte("log=cook&pwd=kettle"))
		back.SetStatus(302)
		back.SetAnswer("", location) // any address is read without a panic
	})
}

// A code that somebody could guess is short, or has nothing but digits. A token
// that has expired is neither, and everybody in an office has another one.
func TestLongTokensAreNoCodes(t *testing.T) {
	const jwt, opaque = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbm4ifQ.c2ln", "q7Xb/2Lk9+ZtR4vWm8sYcNf1HgPd0eAu"
	for _, c := range []struct {
		path, contentType, body string
		want                    bool
	}{
		{"/api/token/verify", "application/json", `{"token":"` + jwt + `"}`, false}, {"/auth/refresh", "application/json", `{"token":"` + opaque + `"}`, false},
		{"/auth/refresh", asForm, "token=" + url.QueryEscape(opaque), false}, {"/api/push/token", "application/json", `{"deviceToken":"` + strings.Repeat("ab12", 16) + `"}`, false},
		{"/oauth/token", asForm, "grant_type=client_credentials&client_id=portal&client_secret=" + strings.Repeat("k3", 20), false},
		{"/login/otp", asForm, "token=471100", true}, {"/login/otp", asForm, "code=KTL-471-100", true}, {"/login/otp", asForm, "code=" + strings.Repeat("0", 40) + "4711", true},
		{"/pay", asForm, "cardNumber=4111+1111+1111+1111", true}, {"/login", asForm, "password=" + strings.Repeat("kettle-", 8), true},
		{"/login", asForm, "password=kettle&token=" + jwt, true},
		{"/auth/refresh", "application/json", `{"token":"48213:` + strings.Repeat("kT", 20) + `"}`, false}, {"/order/confirm", "application/json", `{"postcode":"70100 Stuttgart"}`, false},
		{"/graphql/login", "application/json", `{"query":"mutation { verify(otp: 471100) { token user { id email name phone } } }"}`, true},
		{"/login/otp", "application/json", `{"code":"4711\n\n\n\n\n\n\n\n\n\n\u0020\u0020\u0020"}`, true}, {"/login/otp", asForm, "code=4711" + strings.Repeat("%20", 12), true},
		{"/login/otp", asForm, "code=" + strings.Repeat("+", 30) + "KTL-4711" + strings.Repeat("-", 30), true}, {"/login/otp", asForm, "code=" + strings.Repeat("-", 30), false},
	} {
		ev := &Event{Method: "POST", ContentType: c.contentType}
		ev.SetText(c.path, "", []byte(c.body))
		if ev.SetStatus(401); (ev.Guess() != 0) != c.want {
			t.Errorf("%s %s: a guess %t", c.path, c.body, !c.want)
		}
	}
	// The token is new each time, and the password the same.
	guess := func(token string) uint64 {
		ev := &Event{Method: "POST", ContentType: asForm}
		ev.SetText("/login", "", []byte("password=kettle&token="+token))
		ev.SetStatus(401)
		return ev.Guess()
	}
	if guess(jwt) != guess(jwt+"x") {
		t.Error("another token is another guess")
	}
	code := func(body string) uint64 {
		ev := &Event{Method: "POST", ContentType: asForm}
		ev.SetText("/login/otp", "", []byte(body))
		ev.SetStatus(401)
		return ev.Guess()
	}
	for _, same := range []string{"code=4711++++", "code=47-11", "code=4711%0A", "code=4711%20%20) and more"} {
		if code("code=4711") != code(same) || code("code=4712") == code(same) {
			t.Errorf("%s is another code than 4711", same)
		}
	}
}

// Somebody types a password only if nothing else in the request changes.
func TestTypingChangesNothingElse(t *testing.T) {
	type sent struct {
		query, body, cookie string
		typing              bool
	}
	for name, list := range map[string][]sent{
		"typing":                {{"", "email=a&password=kett", "", false}, {"", "email=a&password=kettl", "", true}, {"", "email=a&password=kettle", "", true}},
		"with the time":         {{"at=1798272008", "password=kett", "", false}, {"at=1798272009", "password=kettl", "", true}},
		"a card number":         {{"", "cardNumber=4111&name=a", "", false}, {"", "cardNumber=41111&name=a", "", true}, {"", "cardNumber=4111+11&name=a", "", true}, {"", "cardNumber=4111+12&name=a", "", false}},
		"in two fields":         {{"", "password=kett&again_password=kett", "", false}, {"", "password=kettl&again_password=kettl", "", true}},
		"an attack beside":      {{"", "q=1'+or+a&password=kett", "", false}, {"", "q=1'+or+b&password=kettl", "", false}},
		"numbers of an attack":  {{"", "q=1'+and+ascii(pw)>64&password=kett", "", false}, {"", "q=1'+and+ascii(pw)>96&password=kettl", "", false}},
		"in the query":          {{"q=1'+or+a", "password=kett", "", false}, {"q=1'+or+b", "password=kettl", "", false}},
		"in a cookie":           {{"", "password=kett", "id=1' or a=1", false}, {"", "password=kettl", "id=1' or b=1", false}},
		"after a lot":           {{"", strings.Repeat("a=b&", 300) + "q=x&password=kett", "", false}, {"", strings.Repeat("a=b&", 300) + "q=y&password=kettl", "", false}},
		"a list in more fields": {{"", "password=kettle", "", false}, {"", "password_0=kettle&password=teapot", "", false}, {"", "password_0=kettle&password_1=teapot&password=saucer", "", false}},
		"a list in one":         {{"", "password=kettle", "", false}, {"", "password=kettle&password=teapot", "", false}},
	} {
		var g Guesses
		for i, s := range list {
			ev := &Event{Method: "POST", ContentType: asForm}
			ev.SetHeaders(http.Header{"Cookie": {s.cookie}})
			ev.SetText("/register", s.query, []byte(s.body))
			ev.SetStatus(422)
			if got := g.Typing(ev); got != s.typing {
				t.Errorf("%s, %d: %t", name, i, got)
			}
		}
	}
}

// Forms in an alphabet that is not made of ASCII cannot be read, and no browser
// sends one. Whatever changes in it may be the password.
func TestFormsNobodyCanRead(t *testing.T) {
	for charset, want := range map[string]bool{
		"": false, "; charset=UTF-8": false, `; charset="utf-8"`: false, "; charset=utf8mb4": false, "; charset=iso-8859-1": false, "; charset=Windows-1252": false,
		"; charset=Shift_JIS": false, "; charset=gb18030": false, "; charset=EUC-KR": false, "; charset=big5": false, "; charset=None": false, "; charset=": false,
		"; charset=IBM037": true, "; charset=cp500": true, "; charset=ebcdic-cp-us": true, ";charset='IBM1047'": true, "; charset=utf-16be": true, "; Charset=UTF-32": true, "; charset=x-IBM1364": true,
		"; charset=utf-8; charset=cp037": true, "; charset=x-EBCDIC-JapaneseAndJapaneseLatin": true,
	} {
		send := func(method, contentType, body string) *Event {
			ev := req(client("203.0.113.9", "x"), method, "/login", "", "", 200)
			ev.ContentType = MediaType(contentType)
			ev.SetHeaders(http.Header{"Content-Type": {contentType}})
			ev.SetText("/login", "", []byte(body))
			ev.SetAnswer("text/html", "")
			return &ev
		}
		var g Guesses
		g.Note(send("POST", asForm+charset, "%A4=%81&%97=%82"))
		if got := g.Note(send("POST", asForm+charset, "%A4=%81&%97=%83")) == Guess; got != want {
			t.Errorf("%q: another password: %t", charset, got)
		}
		if g.Note(send("POST", asForm+charset, "%A4=%81&%97=%83")) != NoGuess {
			t.Errorf("%q: the same form again is a guess", charset)
		}
		if ev := send("POST", "application/json"+charset, "{}"); ev.Credentials {
			t.Errorf("%q: JSON has credentials", charset)
		}
	}
}

// Programs name character sets that do not exist. What they send can be read.
func TestFormsWithAWrongCharset(t *testing.T) {
	for _, form := range []string{"q=kettle", "q=%E6%97%A9&page=2", "%E5%90%8D=%E6%97%A9", "search%5Bq%5D=tea", "a%20b=1", "gr%94%E1e=12"} {
		for _, name := range []string{"undefined", "utf_8", "ansi", "cp437", "ibm037"} {
			ev := req(client("203.0.113.9", "x"), "POST", "/search", "", "", 200)
			ev.ContentType = asForm
			ev.SetHeaders(http.Header{"Content-Type": {asForm + "; charset=" + name}})
			if ev.SetText("/search", "", []byte(form)); ev.Credentials {
				t.Errorf("%q in %s is a password", form, name)
			}
		}
	}
}

// Two bytes for each letter: the names are the same with nothing in between.
func TestFormInUTF16(t *testing.T) {
	ev := req(client("203.0.113.9", "x"), "POST", "/login", "", "", 200)
	ev.ContentType = asForm
	ev.SetHeaders(http.Header{"Content-Type": {asForm + "; charset=utf-16be"}})
	if ev.SetText("/login", "", []byte("%00l%00o%00g=%00m%00e&%00p%00w%00d=%00t%00e%00a")); !ev.Credentials {
		t.Error("a password in UTF-16 is none")
	}
}

func TestFormWithTooManyNamesToRead(t *testing.T) {
	ev := req(client("203.0.113.9", "x"), "POST", "/login", "", "", 200)
	ev.ContentType = asForm
	ev.SetHeaders(http.Header{"Content-Type": {asForm + "; charset=ibm037"}})
	if ev.SetText("/login", "", []byte(strings.Repeat("&", 1000)+"%A4=%81&%97=%82")); !ev.Credentials {
		t.Error("the names after the thousandth field are hidden")
	}
}

// The session of somebody who is signed in says nothing about what pages of other
// sites make the browser send, with the cookie if that is allowed.
func TestSessionOfEmbedded(t *testing.T) {
	s := newSim(t)
	own := client("203.0.113.9", "x")
	other := client("203.0.113.9", "y")
	other.Embedded = true
	lure := req(other, "GET", "/.env", "", "", 200)
	lure.Decoy, lure.ByBindii, lure.SessionKey = true, true, "s"
	s.step(lure, time.Second)
	ev := req(own, "GET", "/", "", "", 200)
	ev.SessionKey = "s"
	if r := s.step(ev, time.Second); r.Score > 0 {
		t.Errorf("%+v", r)
	}
}

func TestNamesOfTokensOfThePage(t *testing.T) {
	for name, want := range map[string]bool{
		"csrf_token": true, "X-XSRF-TOKEN": true, "authenticity_token": true, "__RequestVerificationToken": true, "g-recaptcha-response-code": true,
		"__VIEWSTATE": true, "javax.faces.ViewState": true, "AntiForgeryPassword": true, "logintoken": true, "LoginToken": true, "session_code": true,
		"my_logintoken": false, "logintoken2": false, "session_code_2": false, "password": false, "otp": false, "": false,
	} {
		if got := noSecret(name); got != want {
			t.Errorf("%q: %t", name, got)
		}
	}
}
