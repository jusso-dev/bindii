package scenario

import (
	"encoding/base64"
	"fmt"
	"testing"
	"time"
)

// An office begins its day: each has a token that has expired, and all have the
// browser that the company has chosen. Nobody is trying anything out.
func TestTokensOfAnOfficeHaveExpired(t *testing.T) {
	part := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	jwt := func(i int) string {
		return part(`{"alg":"HS256","typ":"JWT"}`) + "." + part(fmt.Sprintf(`{"sub":"%s%d","exp":17982%05d}`, kitchen[i%24], i, i*37)) + "." + part(fmt.Sprintf("%032x", i*7919))
	}
	for name, body := range map[string]func(i int) string{
		"JWT": func(i int) string { return `{"token":"` + jwt(i) + `"}` },
		"opaque": func(i int) string {
			return `{"token":"` + base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%032x", i*7919))) + `"}`
		},
	} {
		for _, path := range []string{"/api/token/verify", "/auth/refresh", "/session"} {
			e := bundled(t)
			for i := range 100 {
				x := ev("203.0.113.4", time.Duration(i)*3*time.Second, "/", 0)
				x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey = "POST", asJSON, true, "browser"
				x.SetText(path, "", []byte(body(i)))
				x.SetStatus(401)
				if got := acted(run(e, x)); len(got) > 0 {
					t.Errorf("%s to %s: %v at person %d", name, path, got, i+1)
					break
				}
			}
		}
	}
}

// Some pages have a new password checked at each key, and the answer is 422 as
// long as it is too short. Whoever goes through a list gets the same answer.
func TestTypingAPasswordThatIsChecked(t *testing.T) {
	const long = "correct-horse-battery-staple"
	typed := func(i int) string { // to the end, back to the middle, and to the end again
		switch n := i + 1; {
		case n <= len(long):
			return long[:n]
		case n <= len(long)+12:
			return long[:2*len(long)-n]
		default:
			return long[:min(len(long), n-24)]
		}
	}
	for name, c := range map[string]struct {
		password func(i int) string
		want     bool
	}{
		"typing":                        {typed, false},
		"a list":                        {func(i int) string { return kitchen[i%24] + kitchen[(i*7+3)%24] }, true},
		"a list with the start of each": {func(i int) string { return []string{"Company", fmt.Sprint("Company", 1000+i)}[i%2] }, true},
	} {
		for _, status := range []int{400, 422} {
			e, first := bundled(t), 0
			for i := range 60 {
				x := ev("203.0.113.4", time.Duration(i)*300*time.Millisecond, "/", 0)
				x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey, x.Took = "POST", asForm, true, "browser", 40*time.Millisecond
				x.SetText("/register/check", "", []byte("email=cook%40example.com&password="+c.password(i)))
				x.SetStatus(status)
				if len(acted(run(e, x))) > 0 && first == 0 {
					first = i + 1
				}
			}
			if (first > 0) != c.want {
				t.Errorf("%s, %d: held after %d", name, status, first)
			}
		}
	}
}
