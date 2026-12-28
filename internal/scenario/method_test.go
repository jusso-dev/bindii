package scenario

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// Servlets, and older pages in PHP and ASP.NET, take a password from the address as
// well as from a form, and the client chooses the method.
func TestGuessingWithAnyMethodMatches(t *testing.T) {
	modeltest.Simulation(t)
	const html, form = "text/html; charset=UTF-8", "application/x-www-form-urlencoded"
	words := strings.Fields("kettle teapot saucer mug filter beans sugar spoon tray cup jug lid")
	word := func(i int) string { return words[i%12] + words[(i*5+i/12)%12] }
	guess := func(i int) string { return "username=cook&password=" + word(i) }
	for name, c := range map[string]struct {
		method, path, requestType, location string
		query, body                         func(i int) string
		want                                bool
	}{
		"in the address":                        {"GET", "/login.php", "", "", guess, nil, true},
		"in the address, with a type":           {"GET", "/login.php", "text/plain", "", guess, nil, true},
		"in the address, without a body wanted": {"HEAD", "/login.php", "", "", guess, nil, true},
		"in the address of a POST":              {"POST", "/login.php", "application/json", "", guess, func(int) string { return "{}" }, true},
		"Tomcat, in the address": {"GET", "/shop/j_security_check", "", "/shop/login.jsp?error=1", func(i int) string {
			return "j_username=cook&j_password=" + word(i)
		}, nil, true},
		"a form with PUT":   {"PUT", "/account/enter", form, "", nil, guess, true},
		"a form with PATCH": {"PATCH", "/login", form, "/login", nil, guess, true},
		"a form with GET":   {"GET", "/login", form, "/login", nil, guess, true},

		"a form in parts with PUT": {"PUT", "/account/enter", "multipart/form-data; boundary=b", "", nil, func(i int) string {
			return "--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\ncook\r\n--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" + word(i) + "\r\n--b--"
		}, true},
		"with an escaped name": {"GET", "/login", "", "", func(i int) string { return "username=cook&%70assword=" + word(i) }, nil, true},
		"data with PUT, and back to the form": {"PUT", "/login", "application/json", "/login?error=1", nil, func(i int) string {
			return `{"user":"cook","password":"` + word(i) + `"}`
		}, true},

		"a class that signs in": {"GET", "/login", "", "/dashboard", func(i int) string {
			return "user=" + word(i) + "&password=" + word(i+7)
		}, nil, false},
		"a class that gets a page and no redirect": {"GET", "/login", "", "", func(i int) string {
			return "user=" + word(i) + "&password=" + word(i+7)
		}, nil, false},
		"a program with its password in every address": {"GET", "/api/session/items", "", "", func(i int) string {
			return "username=cook&password=tea-pot&item=" + word(i)
		}, nil, false},
		"documents that have a password each": {"GET", "/documents", "", "", func(i int) string {
			return "user=cook&password=" + word(i)
		}, nil, false},
		"a program that names the type of a form each time": {"GET", "/sms/send", form, "", func(i int) string {
			return "username=shop&password=" + word(i)
		}, nil, false},
		"far behind, with an escaped name": {"GET", "/login", "", "", func(i int) string {
			return "x=" + strings.Repeat("a", 5000) + "&username=cook&%70assword=" + word(i)
		}, nil, true},
		"with POST, and no body": {"POST", "/account/enter", form, "", guess, nil, true},
		"far behind in the address": {"GET", "/login", "", "", func(i int) string {
			return "x=" + strings.Repeat("a", 5000) + "&" + guess(i)
		}, nil, true},
		"folders, called pwd": {"GET", "/files", "", "", func(i int) string {
			return "user=cook&pwd=/recipes/" + word(i)
		}, nil, false},
		"people who look for the page to sign in": {"GET", "/login", "", "", func(i int) string { return "next=/" + word(i) }, nil, false},
	} {
		text := func(f func(int) string, i int) string {
			if f == nil {
				return ""
			}
			return f(i)
		}
		status := 200
		if c.location != "" {
			status = 302
		}
		e, first := bundled(t), 0
		for i := range 60 {
			x := ev("203.0.113.4", time.Duration(i)*time.Second, "/", status)
			x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey = c.method, scoring.MediaType(c.requestType), true, "browser"
			x.SetHeaders(http.Header{"Referer": {"https://shop.example/x"}})
			x.SetText(c.path, text(c.query, i), []byte(text(c.body, i)))
			x.SearchGuess(text(c.query, i), []byte(text(c.body, i)), false)
			x.SetAnswer(html, c.location)
			if got := acted(run(e, x)); len(got) > 0 && first == 0 {
				first = i + 1
			}
		}
		if (first > 0) != c.want || first > 15 {
			t.Errorf("%s: first match after %d of 60, want any: %t", name, first, c.want)
		}
	}
}
