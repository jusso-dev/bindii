package scenario

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// Whoever sends many passwords is not always guessing. All of these are answered
// with 200 and data, whether they are right or not.
func TestManyPasswordsOfOrdinaryPeople(t *testing.T) {
	modeltest.Simulation(t)
	word := func(i int) string { return kitchen[i%24] + kitchen[(i*7+i/24)%24] + fmt.Sprint(i%10) }
	sealed := func(i int) string {
		h := sha256.Sum256([]byte(word(i)))
		return base64.StdEncoding.EncodeToString(append(h[:], append(h[:], h[:]...)...))
	}
	type request struct{ path, contentType, body string }
	login := func(user, password string) request {
		return request{"/api/login", asJSON, `{"user":"` + user + `","password":"` + password + `"}`}
	}
	list := func(n int, item func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(item(i) + ",")
		}
		return "[" + strings.TrimSuffix(b.String(), ",") + "]"
	}
	for name, c := range map[string]struct {
		n    int
		gap  time.Duration
		send func(i int) request
	}{
		"somebody who has forgotten it":        {25, 8 * time.Second, func(i int) request { return login("cook", word(i)) }},
		"a class that signs in":                {90, 2 * time.Second, func(i int) request { return login(fmt.Sprintf("pupil%d", i), word(i)) }},
		"a class with the same first password": {90, 2 * time.Second, func(i int) request { return login(fmt.Sprintf("pupil%d", i), "welcome1") }},
		"a program with one password":          {900, time.Second, func(int) request { return login("backup", "kettle-teapot-12") }},
		"a program whose password is encrypted anew": {200, 3 * time.Second, func(i int) request {
			return login("monitor", sealed(i))
		}},
		"somebody who types a new password, four times": {80, 200 * time.Millisecond, func(i int) request {
			return request{"/api/password/strength", asJSON, `{"user":"cook","password":"` + []string{"kettle-and-teapot-77", "saucer-and-mug-88-xx", "filter-coffee-99-abc", "sugar-and-spoon-11-z"}[i/20][:1+i%20] + `"}`}
		}},
		"a password manager that imports": {400, 100 * time.Millisecond, func(i int) request {
			return request{"/apps/passwords/api/1.0/password/create", asJSON, fmt.Sprintf(`{"label":"%s.example","username":"cook@example.com","password":"%s"}`, word(i*3+1), word(i))}
		}},
		"accounts for a school, one by one": {400, 50 * time.Millisecond, func(i int) request {
			return request{"/api/users", asJSON, fmt.Sprintf(`{"username":"pupil%d","password":"%s"}`, i, word(i))}
		}},
		"accounts for a school, fifty at once": {8, time.Second, func(i int) request {
			return request{"/api/users/import", asJSON, list(50, func(n int) string { return fmt.Sprintf(`{"username":"pupil%d","password":"%s"}`, i*50+n, word(i*50+n)) })}
		}},
		"settings with a password for each service": {10, 30 * time.Second, func(i int) request {
			return request{"/admin/settings", asForm, "user=admin&smtp_password=" + word(i) + "&ldap_password=" + word(i+1) + "&db_password=" + word(i+2) + "&proxy_password=" + word(i+3) + "&backup_password=" + word(i+4) + "&radius_password=" + word(i+5)}
		}},
		"a router with six networks": {10, 30 * time.Second, func(i int) request {
			return request{"/api/wifi", asJSON, list(6, func(n int) string { return fmt.Sprintf(`{"ssid":"%s","password":"%s"}`, word(n), word(i*6+n)) })}
		}},
		"somebody who changes it": {6, 20 * time.Second, func(i int) request {
			return request{"/api/account/password", asJSON, `{"user":"cook","old_password":"` + word(i) + `","new_password":"` + word(i+1) + `","confirm_password":"` + word(i+1) + `"}`}
		}},
		"machines that get a password each": {200, 100 * time.Millisecond, func(i int) request {
			return request{fmt.Sprintf("/api/hosts/%s/credentials", word(i*5+3)), asJSON, `{"user":"root","password":"` + word(i) + `"}`}
		}},
	} {
		e := bundled(t)
		for i := range c.n {
			r := c.send(i)
			x := ev("203.0.113.9", time.Duration(i)*c.gap, "/", 0)
			x.Method, x.ContentType, x.Client.CorrelationKey, x.Took = "POST", r.contentType, "browser", 20*time.Millisecond
			x.SetText(r.path, "", []byte(r.body))
			x.SetStatus(200)
			x.SearchGuess("", []byte(r.body), false)
			x.SetAnswer(asJSON, "")
			for _, m := range run(e, x) {
				if m.Action != "log" {
					t.Errorf("%s: %s after %d requests", name, m.Scenario, i+1)
					break
				}
			}
		}
	}
}
