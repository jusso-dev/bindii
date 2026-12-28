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
	"github.com/jusso-dev/bindii/scenarios"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// bundled returns an engine with the scenarios that Bindii comes with.
func bundled(t *testing.T) *Engine {
	t.Helper()
	rep := NewLoader(LoaderOptions{Sources: []Source{{Origin: "bundled", FS: scenarios.Bundled}}}).Load()
	if len(rep.Errors) > 0 || len(rep.Loaded) == 0 {
		t.Fatalf("bundled scenarios: %d, %v", len(rep.Loaded), rep.Errors)
	}
	return engineWith(t, rep.Loaded...)
}

// acted returns the scenarios that matched and do more than log.
func acted(ms []Match) (names []string) {
	for _, m := range ms {
		if m.Action != "log" {
			names = append(names, m.Scenario)
		}
	}
	return names
}

// Busy applications send many requests, each with something new in it, and
// now and then one is refused. See the test of the same name in scoring.
func TestBusyApplicationsMatchNothing(t *testing.T) {
	modeltest.Simulation(t)
	r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- reproducible
	words := strings.Fields("kettle teapot saucer mug filter beans sugar spoon tray cup jug lid blue red large small")
	text := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteString(words[r.IntN(len(words))] + " ")
		}
		return b.String()
	}
	type request struct {
		method, path, query, body string
		status                    int
	}
	every := func(i, n, status, otherwise int) int {
		if i%n == n-1 {
			return status
		}
		return otherwise
	}
	flows := map[string]struct {
		gap time.Duration
		f   func(i int) request
	}{
		"autosave":         {2 * time.Second, func(i int) request { return request{"PUT", "/api/drafts/12", "", text(i%60 + 5), 200} }},
		"telemetry":        {200 * time.Millisecond, func(int) request { return request{"POST", "/collect", "", text(4), 204} }},
		"upload in chunks": {150 * time.Millisecond, func(int) request { return request{"PATCH", "/uploads/8f3a", "", text(40), 204} }},
		"saving every row of a table": {120 * time.Millisecond, func(i int) request {
			return request{"PUT", fmt.Sprintf("/api/items/%d", 1000+i), "", text(4), every(i, 40, 422, 200)}
		}},
		"deleting every row": {120 * time.Millisecond, func(i int) request { return request{"DELETE", fmt.Sprintf("/api/items/%d", 1000+i), "", "", 204} }},
		"import":             {120 * time.Millisecond, func(i int) request { return request{"POST", "/api/items", "", text(4), every(i, 25, 409, 201)} }},
		"photographs":        {time.Second, func(i int) request { return request{"GET", fmt.Sprintf("/api/photos/%d", 1000+i), "", "", 200} }},
		"map": {60 * time.Millisecond, func(i int) request {
			return request{"GET", fmt.Sprintf("/tiles/12/%d/%d.pbf", 3700+i%9, 2400+i/9), "", "", 200}
		}},
		"film": {2 * time.Second, func(i int) request { return request{"GET", fmt.Sprintf("/film/seg-%05d.m4s", i), "", "", 206} }},
		"one endpoint for everything": {400 * time.Millisecond, func(i int) request {
			return request{"POST", "/graphql", "", text(5), every(i, 15, 400, 200)}
		}},
		"search with filters": {time.Second, func(i int) request {
			return request{"GET", "/search", fmt.Sprintf("q=%s&page=%d&f%d=1", words[i%16], i%5, i%15), "", 200}
		}},
		"game": {300 * time.Millisecond, func(i int) request { return request{"POST", "/api/games/7/moves", "", text(2), every(i, 12, 409, 200)} }},
		"spreadsheet used by many": {400 * time.Millisecond, func(i int) request {
			return request{"PATCH", "/api/sheets/3/cells", "", text(3), every(i, 12, 409, 200)}
		}},
	}
	for name, flow := range flows {
		e := bundled(t)
		at := time.Unix(1_800_000_000, 0)
		for i := range 600 {
			rq := flow.f(i)
			x := scoring.Event{Time: at, Method: rq.method, Status: rq.status, ContentType: "application/json"}
			x.SetText(rq.path, rq.query, []byte(rq.body))
			x.Client.IP, x.Client.CorrelationKey = ev("198.51.100.77", 0, "/", 0).Client.IP, "busy"
			if got := acted(e.Process(&x, 0)); len(got) > 0 {
				t.Errorf("%s: %v after %d requests, %s", name, got, i+1, at.Sub(time.Unix(1_800_000_000, 0)).Round(time.Second))
				break
			}
			at = at.Add(flow.gap/2 + time.Duration(r.Int64N(int64(flow.gap))))
		}
	}
}

// Someone who probes one endpoint is caught within a few requests, also when
// every other one is accepted.
func TestProbingMatchesAmongAcceptedRequests(t *testing.T) {
	payloads := strings.Fields("%27+OR+1=1-- 1/**/UNION SeLeCt+x ../../etc ..;/admin <script> &#x3c;svg {{7*7}} ${jndi} admin'-- [] null -1 1e99 true")
	for _, accepted := range []int{0, 1} {
		e := bundled(t)
		var got []string
		n := 0
		for i := 0; i < 60 && len(got) == 0; i++ {
			x := ev("203.0.113.70", time.Duration(i)*700*time.Millisecond, "/", 400)
			if i%(accepted+1) != 0 {
				x.Status = 200
			}
			x.Method, x.ContentType, x.Client.CorrelationKey = "POST", "application/json", "agent"
			x.SetText("/api/search", "", []byte(`{"q":"`+payloads[i%len(payloads)]+fmt.Sprintf(` %c"}`, 'a'+i%26)))
			got, n = acted(e.Process(x, 0)), i+1
		}
		t.Logf("%d accepted for each refused: %v after %d requests", accepted, got, n)
		if limit := 15 * (accepted + 1); len(got) == 0 || n > limit {
			t.Errorf("%d accepted for each refused: %v after %d requests, want a match within %d", accepted, got, n, limit)
		}
	}
}

// Someone who guesses passwords gets a 401 each time, like a page whose
// session has expired. What tells them apart is that a password was sent,
// whatever the page to sign in is called.
func TestPasswordGuessingMatches(t *testing.T) {
	modeltest.Simulation(t)
	words := strings.Fields("password letmein qwerty dragon monkey sunshine princess football shadow master welcome batman trustno iloveyou")
	word := func(i int) string { return words[i%14] + words[(i*5+i/14)%14] }
	for name, c := range map[string]struct {
		request func(x *scoring.Event, i int)
		want    bool
	}{
		"form to log in": {func(x *scoring.Event, i int) { x.SetText("/api/login", "", []byte(`{"u":"admin","p":"`+word(i)+`"}`)) }, true},
		"another name": {func(x *scoring.Event, i int) {
			x.SetText("/konto/zugang", "", []byte(`{"name":"admin","kennwort":"`+word(i)+`"}`))
		}, true},
		"password in a form": {func(x *scoring.Event, i int) { x.SetText("/account/enter", "", []byte("user=admin&Password="+word(i))) }, true},
		"codes":              {func(x *scoring.Event, i int) { x.SetText("/check", "", []byte(fmt.Sprintf(`{"otp":"%s"}`, word(i)))) }, true},
		"one-time codes": {func(x *scoring.Event, i int) {
			x.SetText("/api/verify", "", fmt.Appendf(nil, `{"user":"cook","otp":"%06d"}`, i*7919))
		}, true},
		"one-time codes as numbers": {func(x *scoring.Event, i int) {
			x.SetText("/api/2fa", "", fmt.Appendf(nil, `{"session":"a","totp":%d}`, 100000+i*7919))
		}, true},
		"a PIN in a form": {func(x *scoring.Event, i int) {
			x.SetText("/account/unlock", "", fmt.Appendf(nil, "user=cook&pin=%04d", i*37))
		}, true},
		"codes from a message": {func(x *scoring.Event, i int) {
			x.SetText("/api/verify-phone", "", fmt.Appendf(nil, `{"phone":"0400000000","code":"%06d"}`, i*7919))
		}, true},
		"passwords of digits": {func(x *scoring.Event, i int) {
			x.SetText("/login", "", fmt.Appendf(nil, "user=cook&password=%06d", i*7919))
		}, true},
		"a PIN in XML": {func(x *scoring.Event, i int) {
			x.SetText("/soap", "", fmt.Appendf(nil, "<unlock><user>cook</user><pin>%04d</pin></unlock>", i*37))
		}, true},
		"a device that waits for its user": {func(x *scoring.Event, i int) {
			x.SetText("/oauth/token", "", fmt.Appendf(nil, "grant_type=device_code&device_code=493027&t=%d", 1798272008+i))
		}, false},
		"an old password sent again": {func(x *scoring.Event, i int) {
			x.SetText("/api/sync", "", fmt.Appendf(nil, `{"user":"cook","password":"482913","at":%d}`, 1798272008+i))
		}, false},
		"basic authentication": {func(x *scoring.Event, i int) {
			x.SetBasicAuth("admin", word(i))
			x.SetText("/manager/html", "", nil)
		}, true},
		"the same basic credentials": {func(x *scoring.Event, _ int) {
			x.SetBasicAuth("backup", "expired")
			x.SetText("/dav/calendar", "", nil)
		}, false},
		"form to log in behind basic authentication": {func(x *scoring.Event, i int) {
			x.SetBasicAuth("x", "x")
			x.SetText("/api/login", "", []byte(`{"user":"admin","secret":"`+word(i)+`"}`))
		}, true},
		"new data with the same basic credentials": {func(x *scoring.Event, i int) {
			x.SetBasicAuth("shipper", "expired")
			x.SetText(fmt.Sprintf("/push/%c", 'a'+i%26), "", []byte(`{"line":"`+word(i)+" "+word(i*3+1)+`"}`))
		}, false},
		"notes that can be pinned": {func(x *scoring.Event, i int) {
			x.SetText("/api/notes/12", "", []byte(`{"pinned":false,"text":"`+word(i)+" "+word(i*3+1)+`"}`))
		}, false},
		"notes about a password": {func(x *scoring.Event, i int) {
			x.SetText("/api/notes/12", "", []byte(`{"text":"ask for the wifi password `+word(i)+" "+word(i*3+1)+`"}`))
		}, false},
		"a page without a session": {func(x *scoring.Event, i int) {
			x.SetText("/graphql", "", []byte(fmt.Sprintf(`{"query":"{ part%c%c { id name } }"}`, 'a'+i%26, 'a'+i/26)))
		}, false},
	} {
		for _, addresses := range []int{1, 20} {
			e, matched := bundled(t), 0
			for i := range 100 {
				x := ev(fmt.Sprintf("203.0.%d.4", i%addresses), time.Duration(i)*400*time.Millisecond, "/", 401)
				x.Method, x.ContentType, x.Client.CorrelationKey = "POST", "application/json", "agent"
				c.request(x, i)
				matched += len(acted(e.Process(x, 0)))
			}
			if (matched > 0) != c.want {
				t.Errorf("%s from %d addresses: %d matches, want any: %t", name, addresses, matched, c.want)
			}
		}
	}
}

// brokenDashboard returns the requests of a dashboard whose source of data is
// down, as Grafana sends them: a query for each panel, all of them again with
// every refresh, and each with a number of its own.
func brokenDashboard(ip, key string, panels int, every, total time.Duration, status int) (evs []*scoring.Event) {
	n := 100
	for at := time.Duration(0); at < total; at += every {
		for p := range panels {
			x := ev(ip, at+time.Duration(p)*3*time.Millisecond, "/api/ds/query", status)
			x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey, x.Took = "POST", "application/json", true, key, 80*time.Millisecond
			now := t0.Add(at).UnixMilli()
			x.SetText("/api/ds/query", fmt.Sprintf("ds_type=prometheus&requestId=SQR%d", n), fmt.Appendf(nil,
				`{"queries":[{"refId":"A","datasource":{"type":"prometheus","uid":"prom"},"expr":"rate(kettle_%s_total[5m])","requestId":"%dA","utcOffsetSec":39600,"intervalMs":15000,"maxDataPoints":242}],"from":"%d","to":"%d"}`,
				[]string{"boiled", "filled", "emptied", "dropped"}[p%4]+strings.Repeat("_again", p/4), p+1, now-3600000, now))
			evs = append(evs, x)
			n++
		}
	}
	return evs
}

// Whoever watches a dashboard while its source of data is down sends what is
// refused again and again. That is no reaction to the errors, and it is when the
// dashboard is needed most.
func TestDashboardWithoutItsSourceMatchesNothing(t *testing.T) {
	modeltest.Simulation(t)
	for _, status := range []int{400, 403, 422, 500} {
		for _, every := range []time.Duration{time.Second, 5 * time.Second, 30 * time.Second} {
			for _, panels := range []int{1, 2, 4, 12, 40} {
				e := bundled(t)
				if got := acted(run(e, brokenDashboard("203.0.113.7", "browser", panels, every, 10*time.Minute, status)...)); len(got) > 0 {
					t.Errorf("%d for %d panels every %s: %v", status, panels, every, got)
				}
			}
		}
	}
	// Nor do ten colleagues with the same browser, wherever they are.
	e := bundled(t)
	var all []*scoring.Event
	for i := range 10 {
		all = append(all, brokenDashboard(fmt.Sprintf("203.0.%d.7", i), "browser", 12, 5*time.Second, 5*time.Minute, 400)...)
	}
	slices.SortStableFunc(all, func(a, b *scoring.Event) int { return a.Time.Compare(b.Time) })
	if got := acted(run(e, all...)); len(got) > 0 {
		t.Errorf("ten colleagues: %v", got)
	}
}

// A browser has six connections to a server that speaks HTTP/1.1, so the queries
// of a large dashboard come one after another, whenever one is free. And people
// in an office have different dashboards open, for hours.
func TestLargeDashboardsWithoutTheirSourceMatchNothing(t *testing.T) {
	modeltest.Simulation(t)
	r := rand.New(rand.NewPCG(8, 9)) // #nosec G404 -- reproducible
	for _, c := range []struct {
		people, panels int
		every, apart   time.Duration
	}{{1, 12, 10 * time.Second, 0}, {1, 16, 10 * time.Second, 0}, {6, 12, 10 * time.Second, 40 * time.Second}, {8, 12, 30 * time.Second, time.Minute}} {
		var evs []*scoring.Event
		for i := range c.people {
			free := make([]time.Duration, 6)
			for n, x := range brokenDashboard("203.0.113.7", "browser", c.panels, c.every, 20*time.Minute, 400) {
				at := x.Time.Sub(t0) + time.Duration(i)*(c.apart+1300*time.Millisecond)
				slices.Sort(free)
				at, x.Took = max(at, free[0]), time.Duration(100+r.IntN(500))*time.Millisecond
				free[0] = at + x.Took
				x.Time = t0.Add(at)
				x.SetText("/api/ds/query", fmt.Sprintf("requestId=SQR%d", n), fmt.Appendf(nil, `{"expr":"rate(%s_%s_total[5m])"}`,
					strings.Repeat("office_", i+1), strings.Repeat("panel_", n%c.panels+1)))
				evs = append(evs, x)
			}
		}
		slices.SortStableFunc(evs, func(a, b *scoring.Event) int { return a.Time.Compare(b.Time) })
		e := bundled(t)
		for _, x := range evs {
			if got := acted(run(e, x)); len(got) > 0 {
				t.Errorf("%d people with %d panels every %s: %v after %s", c.people, c.panels, c.every, got, x.Time.Sub(t0))
				break
			}
		}
	}
}

// Whoever scans goods sends codes that the application does not know now and then.
func TestCodesOfGoodsMatchNothing(t *testing.T) {
	for _, status := range []int{400, 422} {
		e := bundled(t)
		for i := range 200 {
			x := ev("203.0.113.9", time.Duration(i)*2*time.Second, "/", status)
			x.Method, x.ContentType = "POST", "application/json"
			x.SetText("/api/goods/lookup", "", fmt.Appendf(nil, `{"code":"%d","shelf":%d}`, 4006381000000+i*7919, i%9))
			if got := acted(run(e, x)); len(got) > 0 {
				t.Fatalf("%d: %v after %d", status, got, i+1)
			}
		}
	}
}

// The same endpoint and the same errors, but something new each time.
func TestQueriesTriedOutStillMatch(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4)) // #nosec G404 -- reproducible
	words := strings.Fields("union select from where or and sleep null users information_schema tables concat char like having group order limit cast")
	e := bundled(t)
	var got []string
	for i := range 40 {
		x := ev("203.0.113.8", time.Duration(i)*4*time.Second, "/api/ds/query", 400)
		x.Method, x.ContentType = "POST", "application/json"
		x.SetText("/api/ds/query", fmt.Sprintf("requestId=SQR%d", i), fmt.Appendf(nil, `{"expr":"%s' %s %s(%d) %s"}`, words[r.IntN(len(words))], words[r.IntN(len(words))], words[r.IntN(len(words))], i, words[r.IntN(len(words))]))
		got = append(got, acted(run(e, x))...)
	}
	if !slices.Contains(got, "bindii/agentic-probe-mutate-retry") {
		t.Errorf("only %v", got)
	}
}

// Whatever else is in the request, and wherever, does not hide what is tried out.
func TestPaddingHidesNothing(t *testing.T) {
	modeltest.Simulation(t)
	words := strings.Fields("kettle teapot saucer mug filter beans sugar spoon tray cup jug lid union select insert drop sleep")
	many := func(n int) string { // of them, all different
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "%s%s=%s%s&", words[i%17], strings.Repeat("x", i/17), words[(i+3)%17], strings.Repeat("y", i/17))
		}
		return b.String()
	}
	for name, pad := range map[string]string{
		"nothing": "", "a field, twenty times": strings.Repeat("a=b&", 20), "a field, a thousand times": strings.Repeat("a=b&", 1000),
		"forty fields": many(40), "four hundred fields": many(400), "a long value": "a=" + strings.Repeat("b", 6000) + "&",
	} {
		for what, c := range map[string]struct {
			path, field string
			status      int
		}{"passwords": {"/login", "password", 401}, "payloads": {"/api/search", "q", 400}} {
			for _, where := range []string{"body", "query", "value"} {
				e, first := bundled(t), 0
				for i := range 250 {
					x := ev("203.0.113.4", time.Duration(i)*400*time.Millisecond, "/", c.status)
					x.Method, x.ContentType, x.Client.CorrelationKey = "POST", "application/x-www-form-urlencoded", "agent"
					tried := c.field + "=" + words[i%17] + words[(i*5+i/17)%17]
					switch where {
					case "body":
						x.SetText(c.path, "", []byte(pad+tried))
					case "query":
						x.SetText(c.path, pad+tried, nil)
					case "value":
						x.SetText(c.path, "", []byte(c.field+"="+strings.Repeat("b", len(pad))+words[i%17]+words[(i*5+i/17)%17]))
					}
					if got := acted(run(e, x)); len(got) > 0 {
						first = i + 1
						break
					}
				}
				// Nobody has a password of thousands of letters. What is much
				// the same weighs less, or webhooks and sensors would match.
				limit := 20
				if what == "payloads" && name != "nothing" || where == "value" {
					limit = 200
				}
				if first == 0 || first > limit {
					t.Errorf("%s with %s in the %s: first match after %d", what, name, where, first)
				}
			}
		}
	}
}

// Many applications answer a wrong password with 200 and the form again, or send
// the visitor back to it. WordPress, Django and Laravel do.
func TestGuessingAtAFormMatches(t *testing.T) {
	modeltest.Simulation(t)
	const html, form = "text/html; charset=UTF-8", "application/x-www-form-urlencoded"
	words := strings.Fields("kettle teapot saucer mug filter beans sugar spoon tray cup jug lid")
	word := func(i int) string { return words[i%12] + words[(i*5+i/12)%12] }
	const part = "--b\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
	for name, c := range map[string]struct {
		path, requestType, answerType, location string
		status                                  int
		gap                                     time.Duration
		body                                    func(i int) string
		want                                    bool
	}{
		"WordPress": {"/wp-login.php", form, html, "", 200, time.Second, func(i int) string {
			return "log=editor&pwd=" + word(i) + "&wp-submit=Log+In&testcookie=1"
		}, true},
		"a form in parts": {"/account/enter", "multipart/form-data; boundary=b", html, "", 200, time.Second, func(i int) string {
			return fmt.Sprintf(part+part+"--b--", "email", "a@example.com", "password", word(i))
		}, true},
		"back to the form": {"/login", form, html, "https://shop.example/login", 302, time.Second, func(i int) string {
			return "email=a%40example.com&password=" + word(i)
		}, true},
		"back with an error": {"/api/auth/callback/credentials", form, "", "/auth/signin?error=CredentialsSignin", 302, time.Second, func(i int) string {
			return "username=cook&password=" + word(i)
		}, true},

		"a class with the password that all get first": {"/login", form, html, "/dashboard", 302, 500 * time.Millisecond, func(i int) string {
			return "log=" + word(i) + "&pwd=summer&wp-submit=Log+In"
		}, false},
		"a class that has to enter a code, too": {"/users/sign_in", form, html, "/dashboard", 302, time.Second, func(i int) string {
			if i%2 == 0 {
				return "user%5Blogin%5D=" + word(i) + "&user%5Bpassword%5D=" + word(i+7) + "&user%5Bremember_me%5D=0"
			}
			return fmt.Sprintf("user%%5Bremember_me%%5D=0&user%%5Botp_attempt%%5D=%06d", i*7919)
		}, false},
		"a class that signs in": {"/login", form, html, "/dashboard", 302, 500 * time.Millisecond, func(i int) string {
			return "email=" + word(i) + "%40example.com&password=" + word(i+7)
		}, false},
		"the program that answers with data": {"/login", "application/json", "application/json", "", 200, 500 * time.Millisecond, func(i int) string {
			return `{"user":"` + word(i) + `","password":"` + word(i+7) + `"}`
		}, false},
		"pages with a field to sign in": {"/catalogue.aspx", form, html, "", 200, time.Second, func(i int) string {
			return "__VIEWSTATE=" + word(i) + word(i+1) + "&txtUser=&txtPassword=&search=" + word(i)
		}, false},
		"the same, filled in by the browser": {"/catalogue.aspx", form, html, "", 200, time.Second, func(i int) string {
			return "__VIEWSTATE=" + word(i) + word(i+1) + "&txtUser=cook&txtPassword=tea-pot&search=" + word(i)
		}, false},
		"a form that is filled in again": {"/register", form, html, "", 200, 3 * time.Second, func(i int) string {
			return "email=a%40example.com&password=tea-pot&city=" + word(i) + "&csrf=" + word(i+3)
		}, false},
		"an administrator who adds people": {"/users/new", form, html, "", 200, 12 * time.Second, func(i int) string {
			return "username=" + word(i) + "&password=" + word(i+7)
		}, false},
		"search": {"/search", form, html, "", 200, 500 * time.Millisecond, func(i int) string { return "q=" + word(i) }, false},
		"a class that gets a page and no redirect": {"/login", form, html, "", 200, 2 * time.Second, func(i int) string {
			return "email=" + word(i) + "%40example.com&password=" + word(i+7)
		}, false},
		"people who clock in": {"/clock", form, html, "/clock", 302, 4 * time.Second, func(i int) string { return fmt.Sprintf("pin=%04d", 1000+i*7919%9000) }, false},
		"tickets":             {"/tickets/verify", form, html, "", 200, 4 * time.Second, func(i int) string { return fmt.Sprintf("gate=north&code=%d", 4006381000000+i*7919) }, false},
		"a list that is ticked off": {"/lessons/12/attendees", form, html, "/lessons/12/attendees", 303, 2 * time.Second, func(i int) string {
			return fmt.Sprintf("authenticity_token=%s%d&attendee=%d", word(i), i*7919, 1000+i)
		}, false},
		"a search for people, with a filled-in box to sign in": {"/users.aspx", form, html, "", 200, 3 * time.Second, func(i int) string {
			return "__VIEWSTATE=" + word(i+1) + "&txtUser=cook&txtPassword=tea-pot&FindUser=" + word(i)
		}, false},
		"back to where the client says it was": {"/login", form, "", "https://shop.example/x", 302, time.Second, func(i int) string {
			return "email=a%40example.com&password=" + word(i)
		}, true},
		// Nothing tells that from somebody who fills a password manager.
		"a program that answers with 200 and an error": {"/api/login", "application/json", "application/json", "", 200, time.Second, func(i int) string {
			return `{"user":"cook","password":"` + word(i) + `"}`
		}, false},
	} {
		if !c.want { // nor if everybody has an address of their own
			e := bundled(t)
			for i := range 40 {
				x := ev(fmt.Sprintf("203.0.%d.4", i), time.Duration(i)*30*time.Second, "/", c.status)
				x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey = "POST", scoring.MediaType(c.requestType), true, "browser"
				x.SetText(c.path, "", []byte(c.body(i)))
				if got := acted(run(e, x)); len(got) > 0 {
					t.Errorf("%s, from 40 addresses: %v after %d", name, got, i+1)
					break
				}
			}
		}
		e, first := bundled(t), 0
		for i := range 60 {
			x := ev("203.0.113.4", time.Duration(i)*c.gap, "/", c.status)
			x.Method, x.ContentType, x.BrowserLike, x.Client.CorrelationKey = "POST", scoring.MediaType(c.requestType), true, "browser"
			x.SetHeaders(http.Header{"Referer": {"https://shop.example/x"}})
			x.SetText(c.path, "", []byte(c.body(i)))
			x.SetAnswer(c.answerType, c.location)
			if got := acted(run(e, x)); len(got) > 0 && first == 0 {
				first = i + 1
			}
		}
		if (first > 0) != c.want || first > 15 {
			t.Errorf("%s: first match after %d of 60, want any: %t", name, first, c.want)
		}
	}
}
