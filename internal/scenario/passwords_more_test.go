package scenario

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

type pwReq struct {
	method, host, path, query, contentType, body string
	status                                       int
	answer                                       string
}

type pwCase struct {
	n    int
	gap  time.Duration
	send func(i int) pwReq
}

func pwWord(i int) string {
	return kitchen[i%24] + kitchen[(i*7+i/24)%24] + fmt.Sprint(i%10)
}

func pwPost(path, body string) pwReq {
	return pwReq{method: "POST", path: path, contentType: asJSON, body: body}
}

func pwForm(path, body string) pwReq {
	return pwReq{method: "POST", path: path, contentType: asForm, body: body}
}

func pwGet(path, query string) pwReq { return pwReq{method: "GET", path: path, query: query} }

func pwSha(i int) []byte { h := sha256.Sum256([]byte(fmt.Sprint("tea", i))); return h[:] }

func pwUUID(i int) string {
	h := hex.EncodeToString(pwSha(i))
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-9" + h[17:20] + "-" + h[20:32]
}

// pwB64 is n bytes that look encrypted.
func pwB64(i, n int) string {
	var b []byte
	for k := 0; len(b) < n; k++ {
		b = append(b, pwSha(i*1000+k)...)
	}
	return base64.StdEncoding.EncodeToString(b[:n])
}

func pwList(n int, item func(i int) string) string {
	parts := make([]string, n)
	for i := range n {
		parts[i] = item(i)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// pwRun sends the requests the way the proxy does, and returns the first match
// that does more than log, or with logs, is about passwords.
func pwRun(t *testing.T, c pwCase, logs bool) string {
	e := bundled(t)
	for i := range c.n {
		r := c.send(i)
		x := ev("203.0.113.9", time.Duration(i)*c.gap, "/", 0)
		x.Method, x.ContentType, x.Client.CorrelationKey, x.Took = r.method, scoring.MediaType(r.contentType), "client", 20*time.Millisecond
		if r.host != "" {
			x.Host = r.host
		}
		h := http.Header{}
		if r.contentType != "" {
			h.Set("Content-Type", r.contentType)
		}
		x.SetHeaders(h)
		x.SetText(r.path, r.query, []byte(r.body))
		status, answer := r.status, r.answer
		if status == 0 {
			status = 200
		}
		if answer == "" {
			answer = asJSON
		}
		x.SetStatus(status)
		x.SearchGuess(r.query, []byte(r.body), false)
		x.SetAnswer(answer, "")
		for _, m := range run(e, x) {
			if m.Action != "log" || logs && m.Scenario == "bindii/credential-retry" {
				return fmt.Sprintf("%s (%s) after %d requests, %s", m.Scenario, m.Action, i+1, time.Duration(i)*c.gap)
			}
		}

	}
	return ""
}

func pwReport(t *testing.T, cases map[string]pwCase, wantHeld bool) {
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		got := pwRun(t, cases[name], true)
		if (got != "") != wantHeld {
			t.Errorf("WRONG  %-62s %s", name, got)
		}
	}
}

// Nobody here guesses at anything.
func TestOrdinaryPasswords(t *testing.T) {
	modeltest.Simulation(t)
	const s = time.Second
	typed := []string{"kettle-and-teapot-77", "saucer-and-mug-88-xx", "filter-coffee-99-abc", "sugar-and-spoon-11-z", "beans-on-toast-22-qq", "large-blue-jug-33-ww"}
	md := func(i int) string { h := md5.Sum(pwSha(i)); return hex.EncodeToString(h[:]) }
	enc := func(i, n int) string { return "2." + pwB64(i, 16) + "|" + pwB64(i+1, n) + "|" + pwB64(i+2, 32) }
	pwReport(t, map[string]pwCase{
		// Numbers, ids and hashes are left out of what has to be the same.
		"id: class signs in with pupil numbers, /api/authenticate": {90, 3 * s, func(i int) pwReq {
			return pwPost("/api/authenticate", fmt.Sprintf(`{"username":"%d","password":"%s"}`, 20261000+i*7, pwWord(i)))
		}},
		"id: phone numbers from a carrier, /oauth/token": {90, 5 * s, func(i int) pwReq {
			return pwForm("/oauth/token", fmt.Sprintf("grant_type=password&client_id=app&username=614%08d&password=%s", 12345678+i*7919, pwWord(i)))
		}},
		"id: phone numbers from a carrier, /api/login": {90, 5 * s, func(i int) pwReq {
			return pwPost("/api/login", fmt.Sprintf(`{"phone":"614%08d","password":"%s"}`, 12345678+i*7919, pwWord(i)))
		}},
		"id: forms in other languages, matricule at /api/login": {90, 3 * s, func(i int) pwReq {
			return pwPost("/api/login", fmt.Sprintf(`{"matricule":"%d","password":"%s"}`, 20261000+i*7, pwWord(i)))
		}},
		"id: devices with serial numbers at /api/auth/login": {90, 2 * s, func(i int) pwReq {
			return pwPost("/api/auth/login", fmt.Sprintf(`{"deviceId":"%s","password":"%s"}`, md(i)[:16], pwWord(i)))
		}},
		"id: accounts one by one, numbers as names, 200": {120, s, func(i int) pwReq {
			return pwPost("/api/users", fmt.Sprintf(`{"username":"%d","password":"%s"}`, 20261000+i, pwWord(i)))
		}},
		"id: new passwords for a school, /api/users/17/password": {120, s, func(i int) pwReq {
			return pwPost(fmt.Sprintf("/api/users/%d/password", 1000+i), fmt.Sprintf(`{"password":"%s"}`, pwWord(i)))
		}},
		"id: new passwords, PATCH with a UUID, 204": {120, s, func(i int) pwReq {
			return pwReq{method: "PATCH", path: "/scim/v2/Users/" + pwUUID(i), contentType: asJSON, body: `{"password":"` + pwWord(i) + `"}`, status: 204}
		}},
		"id: Moodle core_user_update_users": {120, s, func(i int) pwReq {
			return pwForm("/webservice/rest/server.php", fmt.Sprintf("wstoken=%s&wsfunction=core_user_update_users&moodlewsrestformat=json&users%%5B0%%5D%%5Bid%%5D=%d&users%%5B0%%5D%%5Bpassword%%5D=%s", md(1), 1000+i, pwWord(i)))
		}},
		"id: GraphQL updateUser(id, password)": {120, s, func(i int) pwReq {
			return pwPost("/graphql", fmt.Sprintf(`{"query":"mutation { updateUser(id: %d, password: \"%s\") { id } }"}`, 1000+i, pwWord(i)))
		}},
		"id: GraphQL updateUser(id, password), UUIDs": {120, s, func(i int) pwReq {
			return pwPost("/graphql", fmt.Sprintf(`{"query":"mutation { updateUser(id: \"%s\", password: \"%s\") { id } }"}`, pwUUID(i), pwWord(i)))
		}},
		"id: JSON-RPC user.update as in Zabbix": {120, s, func(i int) pwReq {
			return pwPost("/api_jsonrpc.php", fmt.Sprintf(`{"jsonrpc":"2.0","method":"user.update","params":{"userid":"%d","passwd":"%s"},"id":%d}`, 1000+i, pwWord(i), i))
		}},
		"id: an office joins meetings on the hour": {80, 5 * s, func(i int) pwReq {
			return pwPost("/api/meetings/join", fmt.Sprintf(`{"meetingId":"8%010d","password":"%s"}`, 5746065123+i*7919, pwWord(i)))
		}},
		"id: webhooks for meetings with a password": {120, 4 * s, func(i int) pwReq {
			return pwPost("/webhooks/meetings", fmt.Sprintf(`{"event":"meeting.created","payload":{"object":{"uuid":"%s","id":%d,"topic":"Appointment","type":2,"start_time":"2026-12-%02dT%02d:00:00Z","duration":30,"password":"%s"}}}`, pwUUID(i), 85746065000+i*7919, 1+i%28, 8+i%9, pwWord(i)))
		}},
		// The letters of several people who type at the same time.
		"typing: one person, two passwords": {40, 300 * time.Millisecond, func(i int) pwReq {
			return pwPost("/api/password/strength", `{"password":"`+typed[i/20][:1+i%20]+`"}`)
		}},
		"typing: three people at once, two passwords each": {120, 150 * time.Millisecond, func(i int) pwReq {
			return pwPost("/api/password/strength", `{"password":"`+typed[i%3+3*(i/60)][:1+i%60/3]+`"}`)
		}},
		"typing: five people at once": {100, 100 * time.Millisecond, func(i int) pwReq {
			return pwPost("/api/password/strength", `{"password":"`+typed[i%5][:1+i/5]+`"}`)
		}},
		"typing: a password audit of a vault": {150, 200 * time.Millisecond, func(i int) pwReq {
			return pwPost("/api/password/strength", `{"password":"`+pwWord(i)+`"}`)
		}},
		"typing: an audit of a vault that says whose it is": {150, 200 * time.Millisecond, func(i int) pwReq {
			return pwPost("/api/password/strength", `{"user":"cook","password":"`+pwWord(i)+`"}`)
		}},
		"typing: somebody new, four times, checked at each key": {80, 200 * time.Millisecond, func(i int) pwReq {
			return pwPost("/api/me", `{"user":"cook","password":"`+typed[i/20][:1+i%20]+`"}`)
		}},
		// Names that are not those of a password.
		"name: tickets at a gate, pass": {90, 5 * s, func(i int) pwReq {
			return pwPost("/api/scan", fmt.Sprintf(`{"gate":"north","pass":"K%s"}`, strings.ToUpper(md(i)[:9])))
		}},
		"name: tickets at a gate, pass_id": {90, 5 * s, func(i int) pwReq {
			return pwPost("/api/scan", fmt.Sprintf(`{"gate":"north","pass_id":%d}`, 700000+i*37))
		}},
		"name: a machine counts what passes": {120, 5 * s, func(i int) pwReq {
			return pwPost("/api/line/stats", fmt.Sprintf(`{"line":3,"pass":%d,"fail":%d}`, 12034+i*9, i/8))
		}},
		"name: links to choose a new password": {90, 5 * s, func(i int) pwReq {
			q := pwGet("/users/password/edit", "reset_password_token="+strings.NewReplacer("+", "a", "/", "b", "=", "").Replace(pwB64(i, 15)))
			q.answer = "text/html"
			return q
		}},
		"name: a vault shows its entries by password_id": {90, 2 * s, func(i int) pwReq {
			return pwGet("/api/entry", fmt.Sprintf("password_id=%d", 1001+i))
		}},
		// One user name, many machines.
		"host: a program that signs in to a hundred sites": {100, s, func(i int) pwReq {
			q := pwPost("/api/login", `{"user":"admin","password":"`+pwWord(i)+`"}`)
			q.host = fmt.Sprintf("site%d.example.com", i)
			return q
		}},
		// Encrypted passwords.
		"long: encrypted": {120, 4 * s, func(i int) pwReq {
			return pwPost("/api/login", `{"user":"monitor","password":"`+pwB64(i, 256)+`"}`)
		}},
		"long: encrypted, and a field that says so": {120, 4 * s, func(i int) pwReq {
			return pwPost("/api/login", `{"user":"monitor","password":"`+pwB64(i, 256)+`","passwordEncrypted":true}`)
		}},
		"long: encrypted, and the id of the key": {120, 4 * s, func(i int) pwReq {
			return pwForm("/login", "user=monitor&pwd="+strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(pwB64(i, 256))+"&pwd_type=rsa2048")
		}},
		// Several passwords for one user in one request.
		"batch: Bitwarden saves entries with a history": {12, 20 * s, func(i int) pwReq {
			q := pwPost("/api/ciphers/"+pwUUID(i), `{"type":1,"folderId":null,"organizationId":null,"name":"`+enc(i*100, 16)+`","notes":null,"login":{"response":null,"uris":[{"match":null,"response":null,"uri":"`+enc(i*100+3, 32)+`"}],"username":"`+enc(i*100+6, 16)+`","password":"`+enc(i*100+9, 16)+`","passwordRevisionDate":"2026-12-27T08:00:00.000Z","totp":null},"passwordHistory":`+
				pwList(5, func(n int) string {
					return `{"lastUsedDate":"2026-12-0` + fmt.Sprint(n+1) + `T08:00:00.000Z","password":"` + enc(i*100+20+n*3, 16) + `"}`
				})+`,"reprompt":0}`)
			q.method = "PUT"
			return q
		}},
		"batch: accounts for a school, sent by one user, names": {5, 5 * s, func(i int) pwReq {
			return pwPost("/api/students/import", `{"user":"admin","students":`+pwList(25, func(n int) string {
				return fmt.Sprintf(`{"name":"%s","password":"%s"}`, pwWord(i*50+n+7), pwWord(i*50+n))
			})+`}`)
		}},
		"batch: a browser's passwords go to a vault, one address": {6, 2 * s, func(i int) pwReq {
			return pwPost("/api/items/import", pwList(20, func(n int) string {
				return fmt.Sprintf(`{"url":"https://%s.example/","username":"cook@example.com","password":"%s"}`, pwWord(i*50+n+7), pwWord(i*50+n))
			}))
		}},
		"batch: servers for monitoring, all with root": {6, 2 * s, func(i int) pwReq {
			return pwPost("/api/hosts/import", pwList(20, func(n int) string {
				return fmt.Sprintf(`{"host":"%s","user":"root","password":"%s"}`, pwWord(i*50+n+7), pwWord(i*50+n))
			}))
		}},
		// Should all be fine.
		"ok: Apollo, one shop customer after another": {90, 3 * s, func(i int) pwReq {
			return pwPost("/graphql", `{"operationName":"SignIn","variables":{"email":"`+pwWord(i+9)+`@example.com","password":"`+pwWord(i)+`"},"query":"mutation SignIn($email: String!, $password: String!) { generateCustomerToken(email: $email, password: $password) { token } }"}`)
		}},
		"ok: Magento, literals": {90, 3 * s, func(i int) pwReq {
			return pwPost("/graphql", `{"query":"mutation { generateCustomerToken(email: \"`+pwWord(i+9)+`@example.com\", password: \"`+pwWord(i)+`\") { token } }"}`)
		}},
		"ok: storefront searches with quotes": {200, s, func(i int) pwReq {
			return pwPost("/graphql", `{"query":"query { products(filter: {name: {match: \"`+pwWord(i)+` \\\"`+pwWord(i+3)+`\\\"\"}}) { items { name } } }"}`)
		}},
		"ok: SOAP with a digest and a nonce": {200, 2 * s, func(i int) pwReq {
			h := sha1.Sum(pwSha(i))
			return pwReq{method: "POST", path: "/services/Orders", contentType: "text/xml", answer: "text/xml", body: `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Header><wsse:Security><wsse:UsernameToken><wsse:Username>till</wsse:Username><wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">` + base64.StdEncoding.EncodeToString(h[:]) + `</wsse:Password><wsse:Nonce>` + pwB64(i, 16) + `</wsse:Nonce><wsu:Created>2026-12-27T08:00:` + fmt.Sprintf("%02d", i%60) + `Z</wsu:Created></wsse:UsernameToken></wsse:Security></s:Header><s:Body><GetOrder><id>` + fmt.Sprint(1000+i) + `</id></GetOrder></s:Body></s:Envelope>`}
		}},
		"ok: SOAP, a digest without attributes": {200, 2 * s, func(i int) pwReq {
			h := sha1.Sum(pwSha(i))
			return pwReq{method: "POST", path: "/services/Orders", contentType: "text/xml", answer: "text/xml", body: `<Envelope><Header><Username>till</Username><Password>` + base64.StdEncoding.EncodeToString(h[:]) + `</Password><Nonce>` + pwB64(i, 16) + `</Nonce><Created>2026-12-27T08:00:` + fmt.Sprintf("%02d", i%60) + `Z</Created></Header><Body><GetOrder><id>` + fmt.Sprint(1000+i) + `</id></GetOrder></Body></Envelope>`}
		}},
		"ok: an SMS gateway with a signed password": {200, 2 * s, func(i int) pwReq {
			return pwForm("/api/send", fmt.Sprintf("account=shop&password=%s&ts=%d&to=614%08d&text=Your+order+is+ready", md(i), 1766822400+i*2, 12345678+i*7919))
		}},
		"ok: a load test with a user each": {600, 100 * time.Millisecond, func(i int) pwReq {
			return pwPost("/api/login", fmt.Sprintf(`{"username":"user%d","password":"%s"}`, i, pwWord(i)))
		}},
		"ok: monitoring that signs in for each check": {600, s, func(i int) pwReq {
			return pwPost("/api/login", `{"username":"monitor","password":"kettle-teapot"}`)
		}},
		"ok: a till, codes of the staff": {90, 5 * s, func(i int) pwReq {
			return pwPost("/api/till/login", fmt.Sprintf(`{"till":4,"pin":"%d"}`, 1000+i*37))
		}},
	}, false)
}

// Everybody here tries one password after another for the user cook, or a few
// users, and gets 200 and JSON.
func TestPasswordsWithoutAnError(t *testing.T) {
	modeltest.Simulation(t)
	const gap = 200 * time.Millisecond
	cases := func(i int) string { // the path in another case each time
		b, bit := []byte("/api/login"), 0
		for k := range b {
			if b[k] < 'a' {
				continue
			}
			if i>>bit&1 == 1 {
				b[k] -= 'a' - 'A'
			}
			bit++
		}
		return string(b)
	}
	batch := func(n int, more string) string {
		b := `{"query":"mutation {`
		for k := range 6 {
			b += fmt.Sprintf(` a%d: login(email: \"cook@example.com\", password: \"%s%d\") { token }`, k, pwWord(n*6+k), n)
		}
		return b + more + ` }"}`
	}
	pwReport(t, map[string]pwCase{
		"plain": {300, gap, func(i int) pwReq {
			return pwPost("/api/login", `{"user":"cook","password":"`+pwWord(i)+`"}`)
		}},
		"the path in another case": {300, gap, func(i int) pwReq {
			return pwPost(cases(i), `{"user":"cook","password":"`+pwWord(i)+`"}`)
		}},
		"PUT": {300, gap, func(i int) pwReq {
			q := pwPost("/api/login", `{"user":"cook","password":"`+pwWord(i)+`"}`)
			q.method = "PUT"
			return q
		}},
		"eight users in turn": {900, gap, func(i int) pwReq {
			return pwPost("/api/login", `{"user":"`+kitchen[i%8]+`","password":"`+pwWord(i)+`"}`)
		}},
		"5 KB before and 1 KB after": {300, gap, func(i int) pwReq {
			return pwPost("/api/login", `{"a":"`+strings.Repeat("x", 5000)+`","user":"cook","password":"`+pwWord(i)+`","b":"`+strings.Repeat("y", 1000)+`"}`)
		}},
		"GraphQL": {300, gap, func(i int) pwReq {
			return pwPost("/graphql", `{"query":"mutation { login(email: \"cook@example.com\", password: \"`+pwWord(i)+`\") { token } }"}`)
		}},
		"GraphQL, variables first, as Apollo writes it": {300, gap, func(i int) pwReq {
			return pwPost("/graphql", `{"operationName":null,"variables":{},"query":"mutation { login(email: \"cook@example.com\", password: \"`+pwWord(i)+`\") { token } }"}`)
		}},
		"batch, six at once": {30, gap, func(i int) pwReq { return pwPost("/graphql", batch(i, "")) }},
		"batch, six at once and one for somebody else, with a random alias": {30, gap, func(i int) pwReq {
			return pwPost("/graphql", batch(i, ` `+pwWord(i)+`: login(email: \"b@example.com\", password: \"kettle\") { token }`))
		}},
		"batch, two users with six each, random alias": {30, gap, func(i int) pwReq {
			b := `{"query":"mutation {`
			for k := range 12 {
				b += fmt.Sprintf(` %s%d: login(email: \"%s@example.com\", password: \"%s%d\") { token }`, pwWord(i), k, []string{"cook", "tea"}[k%2], pwWord(i*12+k), i)
			}
			return pwPost("/graphql", b+` }"}`)
		}},
	}, true)
	// What the docs name as limits.
	pwReport(t, map[string]pwCase{
		"another host each time": {300, gap, func(i int) pwReq {
			q := pwPost("/api/login", `{"user":"cook","password":"`+pwWord(i)+`"}`)
			q.host = fmt.Sprintf("x%d.example", i)
			return q
		}},
		"another user field that is new each time": {300, gap, func(i int) pwReq {
			return pwPost("/api/login", `{"user":"cook","password":"`+pwWord(i)+`","email":"`+pwWord(i*5+2)+`"}`)
		}},
		"nine users in turn": {900, gap, func(i int) pwReq {
			return pwPost("/api/login", `{"user":"`+kitchen[i%9]+`","password":"`+pwWord(i)+`"}`)
		}},
		"GraphQL, a random alias": {300, gap, func(i int) pwReq {
			return pwPost("/graphql", `{"query":"mutation { `+pwWord(i*5+2)+`: login(email: \"cook@example.com\", password: \"`+pwWord(i)+`\") { token } }"}`)
		}},
	}, false)
}

// People whose name is in a field that counts as one only if there is no other.
func TestOrdinaryPasswordFields(t *testing.T) {
	pwReport(t, map[string]pwCase{
		"users: an LDAP proxy with an account of its own": {90, 3 * time.Second, func(i int) pwReq {
			return pwPost("/ldap/auth", `{"bindUser":"cn=proxy","uid":"`+pwWord(i+9)+`","password":"`+pwWord(i)+`"}`)
		}},
		"users: how somebody signs in, and with what": {90, 3 * time.Second, func(i int) pwReq {
			return pwPost("/api/login", fmt.Sprintf(`{"login":"phone","phone":"614%08d","password":"%s"}`, 12345678+i*7919, pwWord(i)))
		}},
		"users: an office adds people at /api/auth/register": {90, 3 * time.Second, func(i int) pwReq {
			return pwPost("/api/auth/register", `{"invitedByEmail":"office@school.example","name":"`+pwWord(i+9)+`","password":"`+pwWord(i)+`"}`)
		}},
	}, false)
}

// pwNotHeld is for those who may be logged, because what they send could be
// guesses as well, but must not be held.
func pwNotHeld(t *testing.T, cases map[string]pwCase) {
	t.Helper()
	for name, c := range cases {
		if got := pwRun(t, c, false); got != "" {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// Nobody here guesses at anything. Every case that is reported would be held
// for an hour.
func TestPasswordsOfGroups(t *testing.T) {
	modeltest.Simulation(t)
	const s = time.Second
	words := func(i int) string { return pwWord(i) }
	pwNotHeld(t, map[string]pwCase{
		// Who it is stands in the Authorization field or a cookie.
		"header: a class changes its first password, /api/auth/change-password": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/auth/change-password", `{"oldPassword":"`+words(i)+`","newPassword":"`+words(i+100)+`x","confirmPassword":"`+words(i+100)+`x"}`)
		}},
		"header: the same with 204": {75, 7 * s, func(i int) pwReq {
			q := pwPost("/auth/password", `{"password":"`+words(i)+`"}`)
			q.method, q.status = "PUT", 204
			return q
		}},
		"header: the name first, then the password alone, /login/password": {75, 7 * s, func(i int) pwReq {
			return pwPost("/login/password", `{"password":"`+words(i)+`"}`)
		}},
		"header: screens are unlocked, /api/session/unlock": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/session/unlock", `{"password":"`+words(i)+`"}`)
		}},
		"header: Laravel, /user/confirm-password": {75, 7 * s, func(i int) pwReq {
			return pwPost("/user/confirm-password", `{"password":"`+words(i)+`"}`)
		}},
		"header: accounts are activated, /api/account/activate": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/account/activate", `{"password":"`+words(i)+`","passwordConfirmation":"`+words(i)+`"}`)
		}},
		// Tickets.
		"pass: tickets at a gate, /api/passes/verify": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/passes/verify", fmt.Sprintf(`{"gate":"north","pass":"K%06d"}`, i*7919))
		}},
		"pass: the same with GET": {75, 7 * s, func(i int) pwReq {
			return pwGet("/api/verify", fmt.Sprintf("gate=north&pass=K%06d", i*7919))
		}},
		"pass: passNumber, /checkin/confirm": {75, 7 * s, func(i int) pwReq {
			return pwPost("/checkin/confirm", fmt.Sprintf(`{"gate":"A4","passNumber":"%08d"}`, 1000000+i*7919))
		}},
		"pass: pass_id, /visitors/verify": {75, 7 * s, func(i int) pwReq {
			return pwPost("/visitors/verify", fmt.Sprintf(`{"desk":2,"pass_id":%d}`, 700000+i*37))
		}},
		"pass: senha, a number in a queue, /api/senhas/confirmar": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/senhas/confirmar", fmt.Sprintf(`{"local":"norte","senha":"A%04d"}`, i))
		}},
		// One user name, and what tells one from another stands elsewhere.
		"tenant: admin at sixty companies, /api/auth/login": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/auth/login", `{"tenant":"`+words(i+9)+`","username":"admin","password":"`+words(i)+`"}`)
		}},
		"tenant: SAP Business One, /b1s/v1/Login": {75, 7 * s, func(i int) pwReq {
			return pwPost("/b1s/v1/Login", `{"CompanyDB":"`+words(i+9)+`","UserName":"manager","Password":"`+words(i)+`"}`)
		}},
		"device: an MQTT broker asks, /mqtt/auth, form": {75, 7 * s, func(i int) pwReq {
			return pwForm("/mqtt/auth", "clientid=sensor-"+words(i+9)+"&username=device&password="+pwUUID(i))
		}},
		"device: an MQTT broker asks, /mqtt/auth, JSON": {75, 7 * s, func(i int) pwReq {
			return pwPost("/mqtt/auth", `{"clientid":"sensor-`+words(i+9)+`","username":"device","password":"`+pwUUID(i)+`"}`)
		}},
		"device: cameras behind a gateway, /api/login": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/login", fmt.Sprintf(`{"camera":"cam-%d","user":"admin","password":"%s"}`, i, words(i)))
		}},
		"name: a school in account, the pupil in matricule": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/login", fmt.Sprintf(`{"account":"school-12","matricule":"%d","password":"%s"}`, 20261000+i, words(i)))
		}},
		"name: a company in customer, the person in identity": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/login", `{"customer":"acme","identity":"`+words(i+9)+`","password":"`+words(i)+`"}`)
		}},
		"name: UserPrincipalName and an account": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/login", `{"account":"acme","userPrincipalName":"`+words(i+9)+`@acme.example","password":"`+words(i)+`"}`)
		}},
		"name: a form with login=submit first": {75, 7 * s, func(i int) pwReq {
			return pwForm("/login", "login=dologin&matricule="+words(i+9)+"&password="+words(i))
		}},
		// A box for each letter.
		"boxes: six for a password, three people, /login": {3, 60 * s, func(i int) pwReq {
			w := words(i*5) + "abcdef"
			return pwForm("/login", fmt.Sprintf("user=cook%d&password1=%c&password2=%c&password3=%c&password4=%c&password5=%c&password6=%c", i, 'a'+i, 'g'+i, 'm'+i, 'q'+i, 't'+i, w[0]-32))
		}},
		"boxes: JSON, some letters of a password": {3, 60 * s, func(i int) pwReq {
			return pwPost("/api/login", fmt.Sprintf(`{"customerNumber":"47%02d11","password2":"%c","password5":"%c","password6":"%c","password8":"%c","password9":"%c"}`, i, 'a'+i, 'g'+i, 'm'+i, 'q'+i, 't'+i))
		}},
		// Words that are a password only in another language.
		"word: an Italian game with words, a nickname": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/gioco", `{"nickname":"anna","parola":"`+words(i)+`"}`)
		}},
		"word: a Polish dictionary, GET, uid": {75, 7 * s, func(i int) pwReq {
			return pwGet("/szukaj", "uid=4711abc&haslo="+words(i))
		}},
		// For comparison.
		"control: a class signs in, names": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/auth/login", `{"username":"`+words(i+9)+`","password":"`+words(i)+`"}`)
		}},
		"control: the password in the body, the token too": {75, 7 * s, func(i int) pwReq {
			return pwPost("/auth/reset-password", `{"token":"`+pwUUID(i)+`","password":"`+words(i)+`"}`)
		}},
	})
}

// More fields that only look like users or passwords.
func TestPasswordsOfMoreGroups(t *testing.T) {
	const s = time.Second
	pwNotHeld(t, map[string]pwCase{
		"voucher: guests in a network, /api/auth/wifi": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/auth/wifi", `{"ssid":"guests","password":"`+pwWord(i)+`"}`)
		}},
		"voucher: guest and a password each, /login": {75, 7 * s, func(i int) pwReq {
			return pwPost("/login", `{"username":"guest","password":"`+pwWord(i)+`"}`)
		}},
		"count: a machine that has an id says what passes": {120, 5 * s, func(i int) pwReq {
			return pwPost("/api/line/stats", fmt.Sprintf(`{"id":"press-3","pass":%d}`, 12034+i*9))
		}},
		"count: a test run says how far it is": {120, 5 * s, func(i int) pwReq {
			return pwPost("/api/runs/progress", fmt.Sprintf(`{"name":"nightly","pass":%d,"fail":0}`, 1034+i*19))
		}},
		"exam: a personal password each, /api/exams/unlock": {75, 7 * s, func(i int) pwReq {
			return pwPost("/api/exams/unlock", `{"exam":"maths","password":"`+pwWord(i)+`"}`)
		}},
		// These are fine, I think.
		"fine: /session with a password alone": {75, 7 * s, func(i int) pwReq { return pwPost("/session", `{"password":"`+pwWord(i)+`"}`) }},
		"fine: /oauth/token, one account for many devices": {75, 7 * s, func(i int) pwReq {
			return pwForm("/oauth/token", "grant_type=password&username=device&device_id="+pwUUID(i)+"&password="+pwWord(i))
		}},
		"fine: /oauth/token, secrets of clients": {75, 7 * s, func(i int) pwReq {
			return pwForm("/oauth/token", "grant_type=client_credentials&client_id="+pwUUID(i)+"&client_secret="+pwB64(i, 24))
		}},
		"fine: /auth/verify, a passcode": {75, 7 * s, func(i int) pwReq { return pwPost("/auth/verify", fmt.Sprintf(`{"passcode":"%06d"}`, i*7919)) }},
		"fine: /auth/otp":                {75, 7 * s, func(i int) pwReq { return pwPost("/auth/otp", fmt.Sprintf(`{"user":"till","otp":"%06d"}`, i*7919)) }},
		"fine: GraphQL changePassword with a token in the header": {75, 7 * s, func(i int) pwReq {
			return pwPost("/graphql", `{"query":"mutation($a:String!,$b:String!){changePassword(currentPassword:$a,newPassword:$b){ok}}","variables":{"a":"`+pwWord(i)+`","b":"`+pwWord(i+50)+`"}}`)
		}},
		"fine: NextAuth with a CSRF token": {75, 7 * s, func(i int) pwReq {
			return pwForm("/api/auth/callback/credentials", "matricule="+pwWord(i+9)+"&password="+pwWord(i)+"&csrfToken="+pwUUID(i)+"&json=true")
		}},
		"fine: Keycloak resets passwords": {75, 7 * s, func(i int) pwReq {
			q := pwPost("/auth/admin/realms/school/users/"+pwUUID(i)+"/reset-password", `{"type":"password","value":"`+pwWord(i)+`","temporary":true}`)
			q.method, q.status = "PUT", 204
			return q
		}},
		"fine: HashiCorp Vault, userpass": {75, 7 * s, func(i int) pwReq {
			return pwPost("/v1/auth/userpass/login/"+pwWord(i+9), `{"password":"`+pwWord(i)+`"}`)
		}},
		"fine: people register at /auth/register": {75, 7 * s, func(i int) pwReq {
			return pwPost("/auth/register", `{"email":"`+pwWord(i+9)+`@example.com","password":"`+pwWord(i)+`"}`)
		}},
	})
}
