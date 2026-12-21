package fixtures

import (
	"regexp"
	"strings"
	"testing"
)

// The fixtures must parse and must not carry anything that looks like
// personal data.
func TestSessionsParseAndAreSanitised(t *testing.T) {
	ss, err := Sessions()
	if err != nil || len(ss) < 5 {
		t.Fatalf("%d sessions: %v", len(ss), err)
	}
	email := regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	ipv4 := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	for _, s := range ss {
		for _, st := range s.Steps {
			all := st.Path + " " + st.Body + " " + st.Form
			if email.MatchString(all) || ipv4.MatchString(all) || strings.Contains(strings.ToLower(all), "bearer") {
				t.Errorf("%s: step %q looks like personal data", s.Name, all)
			}
			if !strings.HasPrefix(st.Path, "/") || st.Method == "" {
				t.Errorf("%s: bad step %+v", s.Name, st)
			}
		}
	}
}
