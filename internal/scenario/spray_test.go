package scenario

import (
	"fmt"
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
