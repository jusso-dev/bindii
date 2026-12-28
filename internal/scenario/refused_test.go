package scenario

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// refusedClient sends requests that are refused, one after another.
type refusedClient struct {
	path, contentType string
	status            int
	every             time.Duration
	body              func(i int) string
}

// firstMatch returns after how many of n requests a scenario acts, or 0.
func (c refusedClient) firstMatch(t *testing.T, n int, address func(i int) string) int {
	t.Helper()
	e := bundled(t)
	for i := range n {
		x := ev(address(i), time.Duration(i)*c.every, "/", c.status)
		x.Method, x.ContentType, x.Client.CorrelationKey, x.Took = "POST", scoring.MediaType(c.contentType), "client", 40*time.Millisecond
		x.SetHeaders(http.Header{"Content-Type": {c.contentType}})
		x.SetText(c.path, "", []byte(c.body(i)))
		if len(acted(run(e, x))) > 0 {
			return i + 1
		}
	}
	return 0
}

const (
	asJSON = "application/json"
	asForm = "application/x-www-form-urlencoded"
)

var kitchen = strings.Fields("kettle teapot saucer mug filter beans sugar spoon tray cup jug lid blue red large small water boil pour stir wait serve taste again")

// Programs go on sending when something is wrong with their token, their licence
// or the receiver, and each request is a little different from the last.
func TestProgramsThatAreRefusedMatchNothing(t *testing.T) {
	modeltest.Simulation(t)
	r := rand.New(rand.NewPCG(8, 8)) // #nosec G404 -- reproducible
	text := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(kitchen[r.IntN(len(kitchen))] + " ")
		}
		return b.String()
	}
	constant := func(n int) string { // members of a JSON object
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `"%s_%c":"%s",`, kitchen[i%24], 'a'+i/24, kitchen[(i+4)%24])
		}
		return b.String()
	}
	const part = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n%s\r\n--b--\r\n"
	draft := text(400)
	for name, c := range map[string]refusedClient{
		"a long text that is saved": {"/api/drafts/12", asJSON, 409, 3 * time.Second, func(int) string {
			draft += text(6)
			return `{"title":"Tea","text":"` + draft + `"}`
		}},
		"the next event for a webhook": {"/webhooks/payments", asJSON, 400, time.Second, func(i int) string {
			return fmt.Sprintf(`{"id":"evt_%s%d","type":"charge.succeeded","created":%d,"data":{%s"amount":%d,"customer":"cus_%s%d"}}`,
				kitchen[i%24], i, 1798272008+i, constant(45), 1000+i*13, kitchen[(i*3)%24], i*7)
		}},
		"a batch that is sent again": {"/v1/collect", asJSON, 403, 5 * time.Second, func(i int) string {
			var b strings.Builder
			for n := range 60 {
				fmt.Fprintf(&b, `{"name":"screen_%s","ts":%d,"props":{"ms":%d}},`, kitchen[n%24], 1798272008000+n*911, 100+n)
			}
			return fmt.Sprintf(`{"events":[%s{}],"sent_at":%d}`, b.String(), 1798272008626+i*5000)
		}},
		"a sensor": {"/api/telemetry", asJSON, 403, 2 * time.Second, func(i int) string {
			return fmt.Sprintf(`{"device":"d1",%s"temp":%d.%d,"uptime":"%ds","at":"2026-12-26T08:%02d:%02d.123Z"}`, constant(12), 20+i%5, i%10, i*2, i/30, i*2%60)
		}},
		"the connectors of a board": {"/api/gpio", asJSON, 401, 200 * time.Millisecond, func(i int) string {
			return fmt.Sprintf(`{"pin":%d,"value":%d}`, i%16+2, 500+i*3)
		}},
		"tickets at a door": {"/api/tickets/verify", asJSON, 409, 3 * time.Second, func(i int) string {
			return fmt.Sprintf(`{"code":"%d","gate":"north"}`, 4006381000000+i*7919)
		}},
		"results of tests": {"/api/results", asJSON, 401, 2 * time.Second, func(i int) string {
			return fmt.Sprintf(`{"suite":"tea","pass":%d,"fail":%d}`, 100+i*3, i%4)
		}},
		"doors, without a session": {"/api/doors/unlock", asJSON, 401, 3 * time.Second, func(i int) string {
			return fmt.Sprintf(`{"door":"%s","at":%d}`, kitchen[i%24], 1798272008+i)
		}},
		"photographs that are too large": {"/api/photos", "multipart/form-data; boundary=b", 413, 2 * time.Second, func(int) string {
			return fmt.Sprintf(part, text(900))
		}},
		"photographs with an old token": {"/api/photos", "multipart/form-data; boundary=b", 403, 2 * time.Second, func(int) string {
			return fmt.Sprintf(part, text(900))
		}},
		"parts of an upload": {"/upload/part", "application/octet-stream", 403, 1500 * time.Millisecond, func(int) string { return text(900) }},
		"a form with a new token each time": {"/orders", asForm, 422, 5 * time.Second, func(int) string {
			return fmt.Sprintf("authenticity_token=%x%%2B%x%%3D%%3D&name=Cook&street=Teapot+Lane&town=Saucer&country=AU&item=kettle&colour=blue&note=leave+at+the+door&ship=fast", r.Uint64(), r.Uint64())
		}},
	} {
		if n := c.firstMatch(t, 80, func(int) string { return "203.0.113.9" }); n > 0 {
			t.Errorf("%s: match after %d", name, n)
		}
	}
	sites := refusedClient{"/api/telemetry", asJSON, 403, 6 * time.Second, func(i int) string {
		return fmt.Sprintf(`{"device":"d1",%s"temp":%d.%d}`, constant(12), 20+i%5, i%10)
	}}
	if n := sites.firstMatch(t, 100, func(i int) string { return fmt.Sprintf("198.51.%d.7", i%10) }); n > 0 {
		t.Errorf("the same sensor at ten sites: match after %d", n)
	}
}

// Whoever tries out passwords or codes can write the names of fields in other
// ways, and an application can give them any name.
func TestGuessesMatchUnderAnyName(t *testing.T) {
	word := func(i int) string { return kitchen[i%24] + kitchen[(i*5+i/24)%24] }
	pin := func(i int) int { return 1000 + i*7919%9000 }
	const part = "--b\r\nContent-Disposition: form-data; name=\"%s\"\r\nContent-Type: text/plain\r\n\r\n%d\r\n--b--\r\n"
	clients := map[string]refusedClient{
		"escaped in JSON":   {"/check", asJSON, 401, 0, func(i int) string { return fmt.Sprintf(`{"user":"a","p\u0069n":"%d"}`, pin(i)) }},
		"escaped in a form": {"/account/enter", asForm, 401, 0, func(i int) string { return "user=a&p%61ssword=" + word(i) }},
		"a part of a form":  {"/check", "multipart/form-data; boundary=b", 401, 0, func(i int) string { return fmt.Sprintf(part, "pin", pin(i)) }},
		"a box for each digit": {"/api/verify", asJSON, 401, 0, func(i int) string {
			return `{"otp":["` + strings.Join(strings.Split(fmt.Sprint(pin(i)), ""), `","`) + `"]}`
		}},
		"with a space before the colon": {"/check", asJSON, 401, 0, func(i int) string { return fmt.Sprintf(`{"user" : "a", "pin" :  %d}`, pin(i)) }},
		"in two groups":                 {"/api/verify", asJSON, 401, 0, func(i int) string { return fmt.Sprintf(`{"user":"a","otp":"%03d %03d"}`, i*37%1000, i*91%1000) }},
		"in brackets":                   {"/account/enter", asForm, 401, 0, func(i int) string { return "user[name]=a&user[password]=" + word(i) }},
		"in escaped brackets":           {"/users/sign_in", asForm, 422, 0, func(i int) string { return fmt.Sprintf("user%%5Botp_attempt%%5D=%d", pin(i)) }},
		"with a space after the sign":   {"/account/enter", asForm, 401, 0, func(i int) string { return "user=a&password= " + word(i) }},
		"with a comma after the type":   {"/check", asForm + ",", 401, 0, func(i int) string { return fmt.Sprintf("user=a&pin=%d", pin(i)) }},
		"a part without quotes": {"/check", "multipart/form-data; boundary=b", 401, 0, func(i int) string {
			return fmt.Sprintf("--b\r\nContent-Disposition: form-data; name=pin\r\n\r\n%d\r\n--b--\r\n", pin(i))
		}},
		"in XML with a space": {"/check", "text/xml", 403, 0, func(i int) string { return fmt.Sprintf("<r><user>a</user><pin >%d</pin></r>", pin(i)) }},
		"at the end of a long form": {"/account/enter", asForm, 401, 0, func(i int) string {
			return strings.Repeat("a=b&", 3000) + "user=a&password=" + word(i)
		}},
		"numbers of cards": {"/pay", asJSON, 402, 0, func(i int) string {
			return fmt.Sprintf(`{"cardNumber":"41111111%08d","expiry":"12/28","amount":100}`, i*7919)
		}},
	}
	for _, name := range []string{"userPin", "emailOtp", "mfaToken", "otpValue", "verificationToken", "smsCode", "pw", "cvv", "new-password"} {
		clients[name] = refusedClient{"/api/verify", asJSON, 401, 0, func(i int) string { return fmt.Sprintf(`{"user":"a","%s":"%06d"}`, name, i*7919) }}
	}
	clients["in the path"] = refusedClient{"", asJSON, 403, 0, func(int) string { return "" }}
	for name, c := range clients {
		e, first := bundled(t), 0
		for i := range 40 {
			path := c.path
			if path == "" {
				path = fmt.Sprintf("/api/unlock/%d", pin(i))
			}
			// Servers that do not look at the case take any of these.
			path = "/" + strings.ToUpper(path[1:min(len(path), 1+i%3)]) + path[min(len(path), 1+i%3):]
			x := ev("203.0.113.9", time.Duration(i)*500*time.Millisecond, "/", c.status)
			x.Method, x.ContentType, x.Client.CorrelationKey = "POST", scoring.MediaType(c.contentType), "agent"
			x.SetHeaders(http.Header{"Content-Type": {c.contentType}})
			x.SetText(path, "", []byte(c.body(i)))
			if len(acted(run(e, x))) > 0 {
				first = i + 1
				break
			}
		}
		if first == 0 || first > 15 {
			t.Errorf("%s: first match after %d", name, first)
		}
	}
}

// Another User-Agent with each guess is another client each time, but the
// address stays. The people of an office have one address too, and some of them
// mistype their password.
func TestGuessesFromOneAddress(t *testing.T) {
	word := func(i int) string { return kitchen[i%24] + kitchen[(i*5+i/24)%24] }
	run60 := func(every time.Duration, status func(i int) int, body func(i int) string) (first int, action string) {
		e := bundled(t)
		for i := range 600 {
			x := ev("203.0.113.9", time.Duration(i)*every, "/", status(i))
			x.Method, x.ContentType, x.Client.CorrelationKey = "POST", asForm, fmt.Sprint("browser", i)
			x.SetText("/login", "", []byte(body(i)))
			for _, m := range e.Process(x, 0) {
				if m.Action != "log" {
					return i + 1, m.Action
				}
			}
		}
		return 0, ""
	}
	always := func(int) int { return 401 }
	guesses := func(i int) string { return "user=cook&password=" + word(i) + fmt.Sprint(i/576) }
	if n, action := run60(1400*time.Millisecond, always, guesses); n == 0 || n > 70 || action != "challenge" {
		t.Errorf("43 guesses a minute: %q after %d", action, n)
	}
	for name, c := range map[string]struct {
		every  time.Duration
		status func(i int) int
		body   func(i int) string
	}{
		"an office of six hundred signs in": {time.Second, func(i int) int {
			if i%12 == 0 {
				return 401
			}
			return 302
		}, func(i int) string { return "user=" + word(i) + "&password=" + word(i+7) }},
		"programs with an old password": {200 * time.Millisecond, always, func(i int) string {
			return fmt.Sprintf("user=robot%s&password=expired&at=%d", string(rune('a'+i%20)), 1798272008+i)
		}},
	} {
		if n, action := run60(c.every, c.status, c.body); n > 0 {
			t.Errorf("%s: %s after %d", name, action, n)
		}
	}
}

// Whoever looks for the reason of an outage opens one dashboard after another
// and goes back in time. The queries are the same, with other steps.
func TestLookingAroundWithoutTheSourceMatchesNothing(t *testing.T) {
	modeltest.Simulation(t)
	r := rand.New(rand.NewPCG(4, 4)) // #nosec G404 -- reproducible
	for round := range 20 {
		e := bundled(t)
		n := 0
		for visit := range 10 {
			at := time.Duration(visit) * 8 * time.Second
			free := make([]time.Duration, 6) // connections
			for p := range 12 {
				slices.Sort(free)
				took := time.Duration(5+r.IntN(40)) * time.Millisecond
				x := ev("203.0.113.7", at+free[0], "/", 400)
				free[0] += took
				x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey, x.Took = "POST", asJSON, true, "browser", took
				n++
				x.SetText("/api/ds/query", fmt.Sprintf("ds_type=prometheus&requestId=SQR%d", n), fmt.Appendf(nil,
					`{"queries":[{"refId":"A","expr":"rate(%s_%c_total[5m])","intervalMs":%d,"maxDataPoints":242}],"from":"%d","to":"%d"}`,
					kitchen[p], 'a'+visit%2, 15000*(visit+1), 1798272008626-visit*3600000, 1798275608626+visit*8000))
				if got := acted(run(e, x)); len(got) > 0 {
					t.Fatalf("round %d: %v at visit %d, query %d", round, got, visit+1, p+1)
				}
			}
		}
	}
}

// During an outage, visitors with the same browser get errors for whatever their
// pages ask for. The endpoint has served them before, and now it fails for what
// worked. Without such a sign, or for addresses that it has never served, errors
// are what an attacker gets who comes from another address each time.
func TestAnOutageIsNoRotation(t *testing.T) {
	for name, c := range map[string]struct {
		visited bool
		reloads string // where pages fail that worked before
		want    bool   // that somebody is held
	}{
		"visitors":                         {true, "/graphql", false},
		"visitors, other pages fail, too":  {true, "/a /b /c", false},
		"visitors, and one page is broken": {true, "/a", true},
		"no sign of an outage":             {true, "", true},
		"never served":                     {false, "/graphql", true},
	} {
		e := bundled(t)
		held := map[string]bool{}
		send := func(at time.Duration, visitor int, path string, query, status int, broken bool) {
			x := ev(fmt.Sprintf("203.0.%d.7", visitor), at, "/", status)
			x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey, x.Took = "POST", asJSON, true, "browser", 40*time.Millisecond
			x.Broken = broken
			if broken {
				x.Worked = 2
			}
			x.SetText(path, "", fmt.Appendf(nil, `{"query":"query { %s { %s } }","page":"%s"}`, kitchen[query%24], kitchen[(query*7+3)%24], kitchen[(query/3)%24]))
			for _, m := range e.Process(x, 0) {
				held[m.Scenario] = true
			}
		}
		at := time.Duration(0)
		for i := range 20 * 3 {
			if c.visited {
				send(at, i%20, "/graphql", i, 200, false)
			}
			at += time.Second
		}
		for i := range 20 * 3 {
			send(at, i%20, "/graphql", 100+i, 500, false)
			// The first errors are of requests that nobody has sent before.
			if paths := strings.Fields(c.reloads); i > 4 && len(paths) > 0 {
				send(at+100*time.Millisecond, i%20, paths[i%len(paths)], i, 500, true)
			}
			at += time.Second
		}
		if (len(held) > 0) != c.want {
			t.Errorf("%s: %v", name, held)
		}
	}
	// One who was served there before does not get away with that.
	e := bundled(t)
	first := 0
	for i := range 40 {
		x := ev("203.0.113.9", time.Duration(i)*time.Second, "/", 500)
		x.Method, x.ContentType, x.Client.CorrelationKey = "POST", asForm, "agent"
		if x.SetText("/api/search", "", []byte("q="+kitchen[i%24]+"' "+kitchen[(i*7+3)%24])); i == 0 {
			x.SetStatus(200)
		}
		if first == 0 && len(acted(run(e, x))) > 0 {
			first = i + 1
		}
	}
	if first == 0 || first > 20 {
		t.Errorf("an attacker who sends a good request first is held after %d", first)
	}
}

// A crowd with the browser of their company, each at an address of their own. An
// application begins to fail for all of them, and they go on opening pages, each
// with seven queries at once. See brokenRequests in the proxy for what is broken.
func TestCrowdInAnOutage(t *testing.T) {
	modeltest.Simulation(t)
	type page struct {
		at        time.Duration
		who, part int
	}
	for _, people := range []int{8, 30} {
		for seed := range uint64(12) {
			r := rand.New(rand.NewPCG(seed, 5)) // #nosec G404 -- reproducible
			var pages []page
			for who := range people {
				for at := time.Duration(r.IntN(25000)) * time.Millisecond; at < 4*time.Minute; at += time.Duration(20000+r.IntN(10000)) * time.Millisecond {
					pages = append(pages, page{at, who, r.IntN(40)})
				}
			}
			slices.SortFunc(pages, func(a, b page) int { return int(a.at - b.at) })
			e := bundled(t)
			worked, failedFor := map[string]bool{}, map[string]map[int]bool{}
			for _, p := range pages {
				for n := range 7 {
					q := p.part*6 + n
					body := fmt.Sprintf(`{"query":"query { %s { %s } }","page":"%s"}`, kitchen[q%24], kitchen[q/24%24], kitchen[p.part%24])
					x := ev(fmt.Sprintf("203.0.%d.7", p.who), p.at+time.Duration(n)*2*time.Millisecond, "/", 200)
					x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey, x.Took = "POST", asJSON, true, "browser", 40*time.Millisecond
					x.SetText("/graphql", "", []byte(body))
					if p.at < time.Minute {
						worked[body] = true
					} else {
						x.SetStatus(500)
						if failedFor[body] == nil {
							failedFor[body] = map[int]bool{}
						}
						x.Broken = worked[body] || len(failedFor[body]) >= 2
						if worked[body] {
							x.Worked = 1
						}
						failedFor[body][p.who] = true
					}
					if got := acted(run(e, x)); len(got) > 0 {
						t.Fatalf("%d people, seed %d: %v at %s", people, seed, got, p.at)
					}
				}
			}
		}
	}
}
