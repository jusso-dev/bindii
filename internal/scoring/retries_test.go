package scoring

import (
	"fmt"
	"strings"
	"testing"
)

func passwordEvent(path, body string, status int) *Event {
	ev := &Event{Method: "POST", ContentType: "application/json"}
	ev.SetText(path, "", []byte(body))
	ev.SetStatus(status)
	return ev
}

func TestRetries(t *testing.T) {
	const login, other = "/api/login", "/graphql"
	send := func(user, password, more string) string {
		return fmt.Sprintf(`{"user":"%s","password":"%s"%s}`, user, password, more)
	}
	long := strings.Repeat("kettle", 11)
	for name, c := range map[string]struct {
		path   string
		status int
		bodies []string
		want   string
	}{
		"another one each time":        {other, 200, []string{send("a", "kettle", ""), send("a", "teapot", ""), send("a", "saucer", "")}, "-++"},
		"the same":                     {other, 200, []string{send("a", "kettle", ""), send("a", "kettle", "")}, "--"},
		"two users in turn":            {other, 200, []string{send("a", "kettle", ""), send("b", "teapot", ""), send("a", "saucer", ""), send("b", "mustard", "")}, "--++"},
		"something else is new":        {other, 200, []string{send("a", "kettle", `,"x":"one"`), send("a", "teapot", `,"x":"two"`)}, "--"},
		"the same where one signs in":  {login, 200, []string{send("a", "kettle", `,"x":"one"`), send("a", "teapot", `,"x":"two"`)}, "-+"},
		"typed":                        {other, 200, []string{send("a", "kett", ""), send("a", "kettl", ""), send("a", "kettle", ""), send("a", "kettl", "")}, "----"},
		"refused, which counts anyway": {other, 401, []string{send("a", "kettle", ""), send("a", "teapot", "")}, "--"},
		"created":                      {other, 201, []string{send("a", "kettle", ""), send("a", "teapot", "")}, "--"},
		"encrypted":                    {other, 200, []string{send("a", long+"a", ""), send("a", long+"b", "")}, "--"},
	} {
		var r Retries
		got := ""
		for _, b := range c.bodies {
			if r.Note(passwordEvent(c.path, b, c.status)) {
				got += "+"
			} else {
				got += "-"
			}
		}
		if got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestPasswordsInOneRequest(t *testing.T) {
	list := func(n int, item string) (s string) {
		for i := range n {
			s += strings.ReplaceAll(item, "#", fmt.Sprintf("%c%d", 'a'+i%26, i))
		}
		return s
	}
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"one":                 {`{"user":"cook","password":"kettle"}`, 0},
		"six in a list":       {`[` + list(6, `{"user":"cook","password":"kettle#"},`) + `{}]`, 6},
		"many":                {`[` + list(90, `{"user":"cook","password":"kettle#"},`) + `{}]`, 16},
		"the same":            {`[` + list(6, `{"user":"cook","password":"kettle"},`) + `{}]`, 0},
		"many users":          {`[` + list(6, `{"user":"cook#","password":"kettle#"},`) + `{}]`, 0},
		"nobody":              {`[` + list(6, `{"ssid":"net#","password":"kettle#"},`) + `{}]`, 0},
		"names with a number": {`{"user":"cook",` + list(6, `"password#":"kettle#",`) + `"x":1}`, 0}, // and a letter
		"GraphQL":             {`{"query":"mutation {` + list(6, ` #: login(email: \"cook\", password: \"kettle#\") { token }`) + `}"}`, 6},
		"GraphQL, a list":     {`[` + list(6, `{"operationName":"L","query":"mutation L { login(email: \"cook\", password: \"kettle#\") { token } }"},`) + `{}]`, 6},
		"several services":    {`{"user":"cook","smtp_password":"kettle1","db_password":"kettle2","ldap_password":"kettle3","vpn_password":"kettle4","ftp_password":"kettle5"}`, 0},
	} {
		if got := passwordEvent("/graphql", c.body, 200).Passwords(); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}
