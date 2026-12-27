package scoring

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func passwordEvent(path, body string, status int) *Event {
	ev := &Event{Method: "POST", ContentType: "application/json"}
	ev.SetText(path, "", []byte(body))
	ev.SetStatus(status)
	ev.SearchGuess("", []byte(body), false)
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
		"another one each time":               {other, 200, []string{send("a", "kettle", ""), send("a", "teapot", ""), send("a", "saucer", "")}, "-++"},
		"the same":                            {other, 200, []string{send("a", "kettle", ""), send("a", "kettle", "")}, "--"},
		"two users in turn":                   {other, 200, []string{send("a", "kettle", ""), send("b", "teapot", ""), send("a", "saucer", ""), send("b", "mustard", "")}, "--++"},
		"something else is new":               {other, 200, []string{send("a", "kettle", `,"x":"one"`), send("a", "teapot", `,"x":"two"`)}, "--"},
		"something is new where one signs in": {login, 200, []string{send("a", "kettle", `,"x":"one"`), send("a", "teapot", `,"x":"two"`)}, "--"},
		"a token of the page is new":          {login, 200, []string{send("a", "kettle", `,"csrf_token":"one","nonce":"x"`), send("a", "teapot", `,"csrf_token":"two","nonce":"y"`)}, "-+"},
		"typed":                               {other, 200, []string{send("a", "kett", ""), send("a", "kettl", ""), send("a", "kettle", ""), send("a", "kettl", "")}, "----"},
		"refused, which counts anyway":        {other, 401, []string{send("a", "kettle", ""), send("a", "teapot", "")}, "--"},
		"created":                             {other, 201, []string{send("a", "kettle", ""), send("a", "teapot", "")}, "--"},
		"encrypted":                           {other, 200, []string{send("a", long+"a", ""), send("a", long+"b", "")}, "--"},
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

// What Bindii answers says nothing about a password.
func TestOwnAnswersAreNoRetries(t *testing.T) {
	var r Retries
	for i, p := range []string{"kettle", "teapot", "saucer"} {
		ev := passwordEvent("/api/login", `{"user":"cook","password":"`+p+`"}`, 200)
		if ev.ByBindii = true; r.Note(ev) {
			t.Errorf("request %d", i)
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
		"many":                {`[` + list(90, `{"user":"cook","password":"kettle#"},`) + `{}]`, 90},
		"the same":            {`[` + list(6, `{"user":"cook","password":"kettle"},`) + `{}]`, 0},
		"many users":          {`[` + list(6, `{"user":"cook#","password":"kettle#"},`) + `{}]`, 0},
		"nobody":              {`[` + list(6, `{"ssid":"net#","password":"kettle#"},`) + `{}]`, 0},
		"names with a number": {`{"user":"cook",` + strings.Repeat(`"password1":"kettle","password2":"teapot","password3":"saucer",`, 1) + `"x":1}`, 3},
		"GraphQL":             {`{"query":"mutation {` + list(6, ` #: login(email: \"cook\", password: \"kettle#\") { token }`) + `}"}`, 6},
		"GraphQL, a list":     {`[` + list(6, `{"operationName":"L","query":"mutation L { login(email: \"cook\", password: \"kettle#\") { token } }"},`) + `{}]`, 6},
		"several services":    {`{"user":"cook","smtp_password":"kettle1","db_password":"kettle2","ldap_password":"kettle3","vpn_password":"kettle4","ftp_password":"kettle5"}`, 0},
	} {
		if got := passwordEvent("/api/login", c.body, 200).Passwords(); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

// Whatever a client sends, this neither panics nor takes one request for two.
func FuzzAttempts(f *testing.F) {
	f.Add("/api/login", "", `[{"user":"cook","password":"kettle"},{"user":"cook","password":"teapot"}]`)
	f.Add("/graphql", "", `{"query":"mutation { a: login(email: \"cook\", password: \"kettle\") { token } }"}`)
	f.Add("/unlock", "a=b&password=x", "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nkettle\r\n--b--")
	f.Fuzz(func(t *testing.T, path, query, body string) {
		var r Retries
		for _, contentType := range []string{"application/json", asForm, "multipart/form-data; boundary=b"} {
			send := func(body string) *Event {
				ev := &Event{Method: "POST"}
				ev.SetHeaders(http.Header{"Content-Type": {contentType}})
				ev.SetText(path, query, []byte(body))
				ev.SetStatus(200)
				ev.SearchGuess(query, []byte(body), false)
				return ev
			}
			a, b := send(body), send(body)
			if (a.attempt == nil) != (b.attempt == nil) || a.attempt != nil && *a.attempt != *b.attempt {
				t.Errorf("%q differs from itself", body)
			}
			if r.Note(a); r.Note(b) {
				t.Errorf("%q was sent twice, and is taken for another password", body)
			}
		}
	})
}
