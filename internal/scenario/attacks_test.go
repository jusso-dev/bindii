package scenario

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// What somebody tries first with an application, five times a second, and after
// how many requests they are held at the latest. 0 is for what is not noticed,
// most of it because the application answers as if all were well. A negative
// number is for what is only logged, because ordinary programs do the same.
func TestTypicalAttacks(t *testing.T) {
	modeltest.Simulation(t)
	const form, page = asForm, "text/html; charset=UTF-8"
	word := func(i int) string { return kitchen[i%24] + kitchen[(i*7+i/24)%24] + fmt.Sprint(i%10) }
	type request struct {
		method, path, query, contentType, body string
		header                                 http.Header
	}
	get := func(path, query string) request { return request{method: "GET", path: path, query: query} }
	post := func(path, contentType, body string) request {
		return request{method: "POST", path: path, contentType: contentType, body: body}
	}
	with := func(name, value string) request {
		return request{method: "GET", path: "/api/me", header: http.Header{name: {value}}}
	}
	blind := func(i int) string { return fmt.Sprintf("1' and ascii(substring(pw,%d,1))>%d-- -", 1+i/7, 32+i*37%90) }
	for name, c := range map[string]struct {
		send   func(i int) request
		status int
		answer string
		held   int
	}{
		"numbers in the path":     {func(i int) request { return get(fmt.Sprintf("/api/invoices/%d", 1000+i*17), "") }, 403, asJSON, -40},
		"numbers in the query":    {func(i int) request { return get("/api/invoice", fmt.Sprintf("id=%d", 1000+i)) }, 404, asJSON, -40},
		"numbers in JSON":         {func(i int) request { return post("/api/invoice", asJSON, fmt.Sprintf(`{"id":%d}`, 1000+i)) }, 403, asJSON, -40},
		"numbers of gift cards":   {func(i int) request { return get(fmt.Sprintf("/api/giftcards/%d/balance", 4006381000000000+i*7919), "") }, 404, asJSON, -40},
		"numbers, all handed out": {func(i int) request { return get(fmt.Sprintf("/api/invoices/%d", 1000+i), "") }, 200, asJSON, 0},
		"UUIDs, which nobody guesses": {func(i int) request {
			return get(fmt.Sprintf("/api/invoices/0e3cc6c1-5b0c-4c1b-9d39-%012x", i*7919), "")
		}, 404, asJSON, 0},
		"coupons, 422":               {func(i int) request { return post("/cart/coupon", form, "coupon="+strings.ToUpper(word(i))) }, 422, asJSON, 20},
		"coupons that count up, 422": {func(i int) request { return post("/cart/coupon", form, fmt.Sprintf("coupon=SAVE%d", 10+i)) }, 422, asJSON, 60},
		"coupons, 200":               {func(i int) request { return post("/cart/coupon", form, "coupon="+strings.ToUpper(word(i))) }, 200, asJSON, 0},
		"who has an account, 404":    {func(i int) request { return post("/password/forgot", form, "email="+word(i)+"%40example.com") }, 404, asJSON, 60},
		"passwords, 401":             {func(i int) request { return post("/api/login", asJSON, `{"user":"cook","password":"`+word(i)+`"}`) }, 401, asJSON, 20},
		"passwords, the form again":  {func(i int) request { return post("/login", form, "user=cook&password="+word(i)) }, 200, page, 20},
		"passwords, in another alphabet": {func(i int) request {
			r := post("/login", form, "%A4%A2%85%99=%83%96%96%92&%97%A6%84=%"+fmt.Sprintf("%02X%%%02X", 0x81+i%9, 0x91+i/9%9)) // IBM037
			r.header = http.Header{"Content-Type": {form + "; charset=ibm037"}}
			return r
		}, 200, page, 20},
		"passwords, 200 with JSON": {func(i int) request { return post("/api/login", asJSON, `{"user":"cook","password":"`+word(i)+`"}`) }, 200, asJSON, -62},
		"passwords, 200, random field": {func(i int) request {
			return post("/api/login", asJSON, `{"user":"cook","password":"`+word(i)+`","r":"`+word(i*5+2)+`"}`)
		}, 200, asJSON, 0},
		"passwords in GraphQL": {func(i int) request {
			return post("/graphql", asJSON, `{"query":"mutation { login(email: \"cook@example.com\", password: \"`+word(i)+`\") { token } }"}`)
		}, 200, asJSON, -62},
		"passwords in variables of GraphQL": {func(i int) request {
			return post("/graphql", asJSON, `{"query":"mutation L($e: String!, $p: String!) { login(email: $e, password: $p) { token } }","variables":{"email":"cook@example.com","password":"`+word(i)+`"}}`)
		}, 200, asJSON, -62},
		"the password of a share": {func(i int) request { return post("/s/unlock", asJSON, `{"password":"`+word(i)+`"}`) }, 200, asJSON, -62},
		"fifty passwords at once, GraphQL": {func(i int) request {
			b := `{"query":"mutation {`
			for n := range 50 {
				b += fmt.Sprintf(` a%d: login(email: \"cook@example.com\", password: \"%s%d\") { token }`, n, word(i*50+n), i)
			}
			return post("/graphql", asJSON, b+` }"}`)
		}, 200, asJSON, 4},
		"fifty passwords at once, a list": {func(i int) request {
			b := `[`
			for n := range 50 {
				b += fmt.Sprintf(`{"user":"cook","password":"%s%d"},`, word(i*50+n), i)
			}
			return post("/api/login", asJSON, strings.TrimSuffix(b, ",")+`]`)
		}, 200, asJSON, 4},
		"codes, 401":                     {func(i int) request { return post("/login/otp", form, fmt.Sprintf("code=%06d", i*7919)) }, 401, page, 20},
		"API keys in the header":         {func(i int) request { return with("X-Api-Key", word(i)+word(i*3+1)) }, 403, asJSON, -70},
		"API keys in the query":          {func(i int) request { return get("/api/me", "api_key="+word(i)+word(i*3+1)) }, 401, asJSON, -70},
		"tokens":                         {func(i int) request { return with("Authorization", "Bearer sk-"+word(i)+word(i*3+1)) }, 401, asJSON, -70},
		"sessions, which nobody guesses": {func(i int) request { return with("Cookie", "session="+word(i)+word(i*3+1)) }, 401, asJSON, 0},
		"names of files":                 {func(i int) request { return get("/"+word(i)+".php", "") }, 404, page, 40},
		"names of files, a page for all": {func(i int) request { return get("/"+word(i)+".php", "") }, 200, page, 0},
		"fields of GraphQL, 400":         {func(i int) request { return post("/graphql", asJSON, `{"query":"{ `+word(i)+` { id } }"}`) }, 400, asJSON, 20},
		"addresses to load": {func(i int) request {
			return post("/preview", asJSON, fmt.Sprintf(`{"url":"http://10.0.%d.%d:8080/"}`, i/250, i%250))
		}, 400, asJSON, 60},
		"ports to load": {func(i int) request {
			return post("/preview", asJSON, fmt.Sprintf(`{"url":"http://127.0.0.1:%d/"}`, 1000+i))
		}, 500, asJSON, 0},
		"injection, 500": {func(i int) request { return get("/items", "q="+word(i)+"'+union+select+"+word(i*3)) }, 500, page, 20},
		"injection, behind the script, 500": {func(i int) request {
			return get("/search.php/"+word(i), "q="+word(i)+"'+union+select+"+word(i*3))
		}, 500, page, 40},
		"injection, behind the script, 400": {func(i int) request { return post("/search.php/"+word(i), asJSON, `{"q":"`+word(i*3)+`'"}`) }, 400, asJSON, 40},
		"injection, behind the script, as a picture": {func(i int) request {
			return get("/Search.PHP/"+word(i)+".png", "q="+word(i)+"'+union+select+"+word(i*3))
		}, 500, page, 40},
		"injection, a new method each time": {func(i int) request {
			return request{method: strings.ToUpper(word(i)), path: "/api/search", contentType: asJSON, body: `{"q":"` + word(i*3) + `'"}`}
		}, 500, asJSON, 20},
		"blind injection, some 500":   {func(i int) request { return get("/items", "id="+strings.ReplaceAll(blind(i), " ", "+")) }, -500, page, 60},
		"blind injection in a cookie": {func(i int) request { return with("Cookie", "lang=en; id="+strings.ReplaceAll(blind(i), ",", "%2C")) }, -500, page, 60},
		"paths of files":              {func(i int) request { return get("/download", "file="+strings.Repeat("..%2F", 1+i%8)+"etc%2F"+word(i)) }, 400, page, 60},
	} {
		e, first, logged := bundled(t), 0, 0
		sc := scoring.NewEngine(scoring.DefaultSettings(), scoring.Options{})
		for i := range 300 {
			r := c.send(i)
			x := ev("203.0.113.9", time.Duration(i)*200*time.Millisecond, "/", 0)
			x.Method, x.ContentType, x.Client.CorrelationKey, x.Took = r.method, scoring.MediaType(r.contentType), "script", 20*time.Millisecond
			x.SetHeaders(r.header)
			x.SetText(r.path, r.query, []byte(r.body))
			if sc.Score(x).Score >= scoring.DefaultSettings().Thresholds.Challenge && first == 0 {
				first = i + 1
			}
			status := c.status
			if status < 0 { // now and then
				if status = 200; i%2 == 0 {
					status = -c.status
				}
			}
			x.SetStatus(status)
			x.SearchGuess(r.query, []byte(r.body), false)
			x.SetAnswer(c.answer, "")
			for _, m := range run(e, x) {
				if m.Action != "log" && first == 0 {
					first = i + 1
				}
				if m.Action == "log" && logged == 0 && m.Scenario != "bindii/agentic-machine-cadence" {
					logged = -(i + 1)
				}
			}
			sc.ObserveSync(*x)
		}
		_ = sc.Close(t.Context())
		if first == 0 {
			first = logged
		}
		if (first > 0) != (c.held > 0) || (first < 0) != (c.held < 0) || max(first, -first) > max(c.held, -c.held) {
			t.Errorf("%s: %d, want %d at most", name, first, c.held)
		}
	}
}
