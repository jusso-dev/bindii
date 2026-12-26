package scenario

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Whoever tries one password for all users of an application that answers with
// the form again gets the challenge, after sixty of them. A school in which all
// have the same password to begin with is sent on to another page.
func TestOnePasswordForManyUsers(t *testing.T) {
	for _, c := range []struct {
		status int
		want   string
	}{{200, "bindii/credential-guessing"}, {302, ""}} {
		e, first, by := bundled(t), 0, ""
		for i := range 100 {
			x := ev("203.0.113.4", time.Duration(i)*4*time.Second, "/", 0)
			x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey = "POST", asForm, true, fmt.Sprint("browser", i)
			x.SetText("/wp-login.php", "", fmt.Appendf(nil, "log=%s%d&pwd=summer&wp-submit=Log+In", kitchen[i%24], i))
			x.SetStatus(c.status)
			x.SetAnswer("text/html; charset=UTF-8", map[int]string{302: "/wp-admin/"}[c.status])
			for _, m := range e.Process(x, 0) {
				if m.Action != "log" && first == 0 {
					first, by = i+1, m.Scenario
				}
			}
		}
		if by != c.want || first > 0 && first < 60 {
			t.Errorf("answered with %d: %q after %d", c.status, by, first)
		}
	}
}

// Whoever goes through a list of API keys is noticed, but only logged. An office
// whose people have to sign in again in the morning is not, if its tokens say
// whose they are, nor is a program with an old key, or one whose key is good.
func TestKeysThatAreTriedOut(t *testing.T) {
	for name, c := range map[string]struct {
		header, value string // with a number
		status        int
		want          bool
	}{
		"a list of keys":           {"X-Api-Key", "kettle-%05d", 403, true},
		"a list of tokens":         {"Authorization", "Bearer sk-%05d", 401, true},
		"the tokens of an office":  {"Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ%05d.c2ln", 401, false},
		"the sessions of a school": {"Cookie", "session=kettle-%05d", 401, false},
		"an old key":               {"X-Api-Key", "kettle-00001", 401, false},
		"keys that are good":       {"X-Api-Key", "kettle-%05d", 200, false},
	} {
		e, first := bundled(t), 0
		for i := range 100 {
			x := ev("203.0.113.4", time.Duration(i)*2*time.Second, "/", 0)
			x.Client.CorrelationKey = fmt.Sprint("browser", i%30)
			value := c.value
			if strings.Contains(value, "%") {
				value = fmt.Sprintf(value, i)
			}
			x.SetHeaders(http.Header{c.header: {value}})
			x.SetText("/api/me", "", nil)
			x.SetStatus(c.status)
			for _, m := range e.Process(x, 0) {
				if m.Action != "log" {
					t.Fatalf("%s: held by %s", name, m.Scenario)
				}
				if first == 0 {
					first = i + 1
				}
			}
		}
		if (first > 0) != c.want || first > 0 && first < 60 {
			t.Errorf("%s: noticed after %d", name, first)
		}
	}
}
