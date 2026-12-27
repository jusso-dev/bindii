package actors

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/test/harness/fixtures"
)

// runners maps actor types to their behaviour.
var runners = map[string]func(ctx context.Context, a *Actor, env *Env){
	"browser":            runBrowser,
	"mobile_api":         runMobile,
	"partner_api":        runPartner,
	"replay":             runReplay,
	"service":            runService,
	"crawler":            runCrawler,
	"shared_nat":         runSharedNAT,
	"scanner":            runScanner,
	"phone_visitor":      runPhoneVisitor,
	"dashboard":          runDashboard,
	"file_sync":          runFileSync,
	"broken_page":        runBrokenPage,
	"forgetful_user":     runForgetfulUser,
	"office_sign_in":     runOfficeSignIn,
	"school":             runOfficeSignIn, // when a lesson begins
	"branch":             runBranch,
	"form_filler":        runFormFiller,
	"probe_mutate_retry": runProbeMutateRetry,
	"encoding_rotation":  runEncodingRotation,
	"enumerator":         runEnumerator,
	"schema_fuzzer":      runSchemaFuzzer,
	"machine_cadence":    runMachineCadence,
	"proxy_rotator":      runProxyRotator,
	"decoy_seeker":       runDecoySeeker,
	"canary_replayer":    runCanaryReplayer,
	"slow_low":           runSlowLow,
	"adaptive":           runAdaptive,
	"ipv6_hopper":        runIPv6Hopper,
	"credential_guesser": runCredentialGuesser,
	"password_batcher":   runPasswordBatcher,
}

// jittered returns base +/- spread, drawn from the actor's own rng.
func (a *Actor) jittered(base, spread time.Duration) time.Duration {
	if spread <= 0 {
		return base
	}
	return base - spread + time.Duration(a.rng.Int64N(int64(2*spread)))
}

// --- benign ---

var pages = []string{"/", "/products", "/about", "/blog/hello-world", "/blog/release-notes", "/login"}

// loadPage fetches a page and its assets, as a browser does.
func (a *Actor) loadPage(ctx context.Context, env *Env, src int, path string) {
	ip := a.ip(src)
	a.do(ctx, env, ip, "GET", path, "", "", map[string]string{"Accept": "text/html"})
	for _, asset := range []string{"/static/site.css", "/static/app.js", "/static/logo.png"} {
		a.do(ctx, env, ip, "GET", asset, "", "", nil)
	}
}

func runBrowser(ctx context.Context, a *Actor, env *Env) {
	for ctx.Err() == nil {
		a.loadPage(ctx, env, 0, pages[a.rng.IntN(len(pages))])
		if a.rng.IntN(5) == 0 {
			a.do(ctx, env, a.ip(0), "GET", fmt.Sprintf("/api/items/%d", 1+a.rng.IntN(500)), "", "", nil)
		}
		if a.rng.IntN(20) == 0 {
			// The occasional mistyped address.
			a.do(ctx, env, a.ip(0), "GET", "/prodcts", "", "", nil)
		}
		if !pause(ctx, env, a.jittered(6*time.Second, 4*time.Second)) {
			return
		}
	}
}

func runMobile(ctx context.Context, a *Actor, env *Env) {
	auth := map[string]string{"Authorization": "Bearer mobile-" + a.ID, "Accept": "application/json"}
	for ctx.Err() == nil {
		a.do(ctx, env, a.ip(0), "GET", "/api/me", "", "", auth)
		a.do(ctx, env, a.ip(0), "GET", fmt.Sprintf("/api/items?page=%d", 1+a.rng.IntN(5)), "", "", auth)
		if !pause(ctx, env, a.jittered(15*time.Second, 3*time.Second)) {
			return
		}
	}
}

// runReplay plays back sanitised benign sessions from the fixtures, in
// an order drawn from the actor's seed, with a browser's fingerprint and
// assets for page loads.
func runReplay(ctx context.Context, a *Actor, env *Env) {
	sessions, err := fixtures.Sessions()
	if err != nil || len(sessions) == 0 {
		return
	}
	for ctx.Err() == nil {
		s := sessions[a.rng.IntN(len(sessions))]
		for _, st := range s.Steps {
			if !pause(ctx, env, time.Duration(st.Think)*time.Millisecond) {
				return
			}
			switch {
			case st.Method == "GET" && !strings.HasPrefix(st.Path, "/api/"):
				a.loadPage(ctx, env, 0, st.Path)
			case st.Form != "":
				a.do(ctx, env, a.ip(0), st.Method, st.Path, "application/x-www-form-urlencoded", st.Form, nil)
			case st.Body != "":
				a.do(ctx, env, a.ip(0), st.Method, st.Path, "application/json", st.Body, nil)
			default:
				a.do(ctx, env, a.ip(0), st.Method, st.Path, "", "", nil)
			}
		}
		if !pause(ctx, env, a.jittered(20*time.Second, 10*time.Second)) {
			return
		}
	}
}

// runPartner is a small B2B integration: its own rare client
// fingerprint, a handful of addresses, authenticated reads and
// occasional writes that the API sometimes rejects (a stale field). It
// tests that rarity and the odd validation error alone do not flag a
// legitimate client.
func runPartner(ctx context.Context, a *Actor, env *Env) {
	auth := map[string]string{"Authorization": "Bearer partner-" + a.ID, "Accept": "application/json"}
	for i := 0; ctx.Err() == nil; i++ {
		src := a.ip(i / 20) // moves between its few egress addresses slowly
		a.do(ctx, env, src, "GET", fmt.Sprintf("/api/items?page=%d", 1+i%20), "", "", auth)
		a.do(ctx, env, src, "GET", fmt.Sprintf("/api/items/%d", 1+a.rng.IntN(200)), "", "", auth)
		if i%10 == 9 {
			body := `{"name": "Order sync", "price": 12}`
			if i%30 == 29 {
				body = `{"name": "Order sync", "price": 12, "sku": "A-1"}` // a field the API does not accept
			}
			a.do(ctx, env, src, "POST", "/api/items", "application/json", body, auth)
		}
		if !pause(ctx, env, a.jittered(3*time.Second, time.Second)) {
			return
		}
	}
}

// runService is a high-rate but regular internal client from an
// allowlisted range.
func runService(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		a.do(ctx, env, a.ip(0), "GET", fmt.Sprintf("/api/items/%d", 1+i%500), "", "", map[string]string{"Accept": "application/json"})
		if !pause(ctx, env, 250*time.Millisecond) {
			return
		}
	}
}

func runCrawler(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		path := pages[i%len(pages)]
		if i%7 == 6 {
			path = fmt.Sprintf("/blog/post-%d", i) // crawlers find old, gone pages
		}
		a.do(ctx, env, a.ip(0), "GET", path, "", "", map[string]string{"Accept": "text/html"})
		if !pause(ctx, env, a.jittered(2*time.Second, time.Second)) {
			return
		}
	}
}

// runSharedNAT is many independent browser users behind one address.
func runSharedNAT(ctx context.Context, a *Actor, env *Env) {
	var wg sync.WaitGroup
	for u := 0; u < a.users; u++ {
		user := &Actor{ID: a.ID, Type: a.Type, Label: a.Label, IPs: a.IPs, AcceptLang: a.AcceptLang,
			UA: browsers[(u+a.rng.IntN(len(browsers)))%len(browsers)], rng: newRand(a.rng.Uint64()), seq: a.seqPtr()}
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each user behind the NAT is its own browser with its own
			// connections; close them when the user is done, since the
			// runner cannot reach them afterwards.
			defer user.CloseIdle()
			if !pause(ctx, env, user.jittered(5*time.Second, 5*time.Second)) {
				return
			}
			runBrowser(ctx, user, env)
		}()
	}
	wg.Wait()
}

// runScanner is an authorised scanner (allowlisted in the profiles that
// include it): it requests many paths, some missing.
func runScanner(ctx context.Context, a *Actor, env *Env) {
	paths := []string{"/", "/robots.txt", "/sitemap.xml", "/login", "/api/items", "/server-status", "/.well-known/security.txt"}
	for i := 0; ctx.Err() == nil; i++ {
		a.do(ctx, env, a.ip(0), "GET", paths[i%len(paths)], "", "", nil)
		if !pause(ctx, env, a.jittered(time.Second, 500*time.Millisecond)) {
			return
		}
	}
}

// runPhoneVisitor reads a few pages on a phone. All of these visitors have
// the same phone, which is not a popular one here, so they share a
// fingerprint that is not common. The phone looks for icons that the site
// does not have.
func runPhoneVisitor(ctx context.Context, a *Actor, env *Env) {
	if !pause(ctx, env, a.jittered(10*time.Second, 10*time.Second)) {
		return
	}
	for ctx.Err() == nil {
		a.loadPage(ctx, env, 0, pages[a.rng.IntN(len(pages))])
		for _, icon := range []string{"/apple-touch-icon-precomposed.png", "/apple-touch-icon.png", "/favicon.ico"} {
			a.do(ctx, env, a.ip(0), "GET", icon, "", "", nil)
		}
		if !pause(ctx, env, a.jittered(20*time.Second, 10*time.Second)) {
			return
		}
	}
}

// parts are what a dashboard shows, each with an endpoint of its own, and
// queries what one with a single endpoint asks for.
var (
	parts = strings.Fields("profile notifications messages projects teams billing features usage activity invitations settings tags")

	queries = []string{"viewer { id name }", "notifications(first: 20) { title read }", "projects(archived: false) { slug owner }",
		"teams { name members }", "billing { plan renews }", "features { key enabled }", "usage(days: 30) { day total }",
		"activity(limit: 50) { actor verb }", "invitations { email }", "settings { theme locale }", "tags { label colour }",
		"messages(unread: true) { from subject }"}
)

// runDashboard uses a single-page application: it loads all its parts at
// once, looks things up as its user types, abandoning each request when the
// next letter comes, and signs in again when its session has expired, which
// it learns from a 401 for every part.
func runDashboard(ctx context.Context, a *Actor, env *Env) {
	load := func() {
		var wg sync.WaitGroup
		for i := range parts {
			// Requests that overlap: each has its own copy of the state that
			// a response changes, and the connections of the browser.
			tab := &Actor{ID: a.ID, Type: a.Type, Label: a.Label, IPs: a.IPs, UA: a.UA, AcceptLang: a.AcceptLang,
				seq: a.seqPtr(), cookies: maps.Clone(a.cookies), client: a.httpClient(env)}
			wg.Add(1)
			go func() {
				defer wg.Done()
				tab.do(ctx, env, tab.ip(0), "GET", "/api/dash/"+parts[i], "", "", nil)
				tab.do(ctx, env, tab.ip(0), "POST", "/graphql", "application/json", fmt.Sprintf(`{"query": "query { %s }"}`, queries[i]), nil)
			}()
		}
		wg.Wait()
	}
	hasty := *env
	hasty.Timeout = 90 * time.Millisecond
	terms := []string{"opening hours on sunday", "how to renew a card", "invoice for november"}
	for i := 0; ctx.Err() == nil; i++ {
		a.loadPage(ctx, env, 0, "/")
		if i%3 == 0 {
			delete(a.cookies, "session") // it has expired
			load()
			a.do(ctx, env, a.ip(0), "POST", "/login", "application/x-www-form-urlencoded", "username=sam&password=correct-horse", nil)
		}
		load()
		term := terms[a.rng.IntN(len(terms))]
		for n := 1; n < len(term) && ctx.Err() == nil; n++ {
			a.do(ctx, &hasty, a.ip(0), "GET", "/api/suggest?q="+url.QueryEscape(term[:n]), "", "", nil)
		}
		a.do(ctx, env, a.ip(0), "GET", "/api/suggest?q="+url.QueryEscape(term), "", "", nil)
		if !pause(ctx, env, a.jittered(30*time.Second, 10*time.Second)) {
			return
		}
	}
}

// runFileSync copies files to a share, as fast as it can. It asks for the list
// without a password first, looks whether each file is there before it sends
// it, and asks for the file that a file manager would keep next to it.
func runFileSync(ctx context.Context, a *Actor, env *Env) {
	auth := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("sync:correct-horse"))}
	for i := 0; ctx.Err() == nil; i++ {
		a.do(ctx, env, a.ip(0), "GET", "/files/", "", "", nil)
		a.do(ctx, env, a.ip(0), "GET", "/files/", "", "", auth)
		for n := 0; n < 40 && ctx.Err() == nil; n++ {
			word := func(i int) string { return parts[i%len(parts)] }
			name := fmt.Sprintf("%s-%s-%s.odt", word(n), word(n/len(parts)+i), word(a.rng.IntN(len(parts))))
			dir := "/files/" + strings.ToLower(a.ID) + "/" + word(i) + "/"
			a.do(ctx, env, a.ip(0), "HEAD", dir+name, "", "", auth)
			a.do(ctx, env, a.ip(0), "PUT", dir+name, "application/octet-stream", "minutes of the meeting", auth)
			a.do(ctx, env, a.ip(0), "HEAD", dir+"._"+name, "", "", auth)
		}
		if !pause(ctx, env, a.jittered(60*time.Second, 20*time.Second)) {
			return
		}
	}
}

// runBrokenPage opens one page or another of an application whose backend goes
// down after a while: whatever the parts ask for together, the answer is an
// error then. One of them has never worked.
func runBrokenPage(ctx context.Context, a *Actor, env *Env) {
	if !pause(ctx, env, a.jittered(10*time.Second, 10*time.Second)) {
		return
	}
	for ctx.Err() == nil {
		a.loadPage(ctx, env, 0, pages[a.rng.IntN(len(pages))])
		i := a.rng.IntN(len(parts))
		var wg sync.WaitGroup
		for n := range 7 {
			tab := &Actor{ID: a.ID, Type: a.Type, Label: a.Label, IPs: a.IPs, UA: a.UA, AcceptLang: a.AcceptLang, seq: a.seqPtr(), client: a.httpClient(env)}
			q := "recommendations { slug }"
			if n < 6 {
				q = queries[(i*6+n)%len(queries)]
			}
			wg.Go(func() {
				tab.do(ctx, env, tab.ip(0), "POST", "/broken/graphql", "application/json", fmt.Sprintf(`{"query": "query { %s }", "page": "%s"}`, q, parts[i%len(parts)]), nil)
			})
		}
		wg.Wait()
		if !pause(ctx, env, a.jittered(25*time.Second, 10*time.Second)) {
			return
		}
	}
}

// signIn has someone sign in who gets the password wrong a few times, each time
// in another way, and says whether there is time left.
func (a *Actor) signIn(ctx context.Context, env *Env, user string, wrong int) bool {
	a.loadPage(ctx, env, 0, "/login")
	password := "horse-of-" + user
	tries := []string{"Horse-of-" + user, "hores-of-" + user, "horse" + user, password + "1", "staple-of-" + user}
	for i := range wrong {
		if !pause(ctx, env, a.jittered(7*time.Second, 3*time.Second)) {
			return false
		}
		a.do(ctx, env, a.ip(0), "POST", "/login", "application/x-www-form-urlencoded", url.Values{"username": {user}, "password": {tries[i%len(tries)]}}.Encode(), nil)
	}
	if !pause(ctx, env, a.jittered(7*time.Second, 3*time.Second)) {
		return false
	}
	a.do(ctx, env, a.ip(0), "POST", "/login", "application/x-www-form-urlencoded", url.Values{"username": {user}, "password": {password}}.Encode(), nil)
	return ctx.Err() == nil
}

// mistakes is how often somebody gets the password wrong before it is right.
// Most people do not, and few do more than once.
func (a *Actor) mistakes() int {
	return []int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 2, 4}[a.rng.IntN(20)]
}

// runForgetfulUser has to sign in again after each short visit.
func runForgetfulUser(ctx context.Context, a *Actor, env *Env) {
	for ctx.Err() == nil {
		delete(a.cookies, "session")
		if !a.signIn(ctx, env, "sam-"+a.ID, a.mistakes()) {
			return
		}
		a.do(ctx, env, a.ip(0), "GET", "/api/me", "", "", nil)
		a.loadPage(ctx, env, 0, "/products")
		if !pause(ctx, env, a.jittered(40*time.Second, 20*time.Second)) {
			return
		}
	}
}

// runOfficeSignIn is the morning of an office: all of its people sign in within
// two minutes, from one address and with the same browser, and many mistype.
func runOfficeSignIn(ctx context.Context, a *Actor, env *Env) {
	var wg sync.WaitGroup
	for u := range a.users {
		user := &Actor{ID: a.ID, Type: a.Type, Label: a.Label, IPs: a.IPs, UA: a.UA, AcceptLang: a.AcceptLang,
			rng: newRand(a.rng.Uint64()), seq: a.seqPtr()}
		wg.Go(func() {
			defer user.CloseIdle() // see runSharedNAT
			// The first one is there when the others come.
			if u > 0 && !pause(ctx, env, user.jittered(60*time.Second, 60*time.Second)) || !user.signIn(ctx, env, fmt.Sprintf("user%d-%s", u+1, a.ID), user.mistakes()) {
				return
			}
			for ctx.Err() == nil {
				user.do(ctx, env, user.ip(0), "GET", "/api/dash/"+parts[user.rng.IntN(len(parts))], "", "", nil)
				user.loadPage(ctx, env, 0, pages[user.rng.IntN(len(pages))])
				if !pause(ctx, env, user.jittered(30*time.Second, 15*time.Second)) {
					return
				}
			}
		})
	}
	wg.Wait()
}

// runFormFiller orders something with a form that the page has checked while it is
// filled in, every few letters. It is refused until all is there.
func runFormFiller(ctx context.Context, a *Actor, env *Env) {
	names := []string{"name", "street", "town", "phone", "email"}
	for pause(ctx, env, a.jittered(20*time.Second, 15*time.Second)) {
		word := func() string { return wordlist[a.rng.IntN(len(wordlist))] }
		full := []string{word() + " " + word(), word() + " street", word() + "ville", fmt.Sprint(400000000 + a.rng.IntN(99999999)), word() + "@" + word() + ".example"}
		have := map[string]string{}
		for _, name := range names {
			have[name] = ""
		}
		for i, value := range full {
			for n := 3; ; n += 4 {
				have[names[i]] = value[:min(n, len(value))]
				body, _ := json.Marshal(have)
				a.do(ctx, env, a.ip(0), "POST", "/api/orders/check", "application/json", string(body), nil)
				if !pause(ctx, env, a.jittered(1500*time.Millisecond, 700*time.Millisecond)) {
					return
				}
				if n >= len(value) {
					break
				}
			}
		}
	}
}

// runBranch is a branch of a company, whose people enter one thing after another
// into the same form all day, and look up the codes of others before. Every tenth
// time they get something wrong and correct it. One code in twenty is unknown, and one
// is that of an item that is not for them.
// The other branches have the same browser.
func runBranch(ctx context.Context, a *Actor, env *Env) {
	auth := map[string]string{"Authorization": "Bearer branch-" + a.ID, "Accept": "application/json"}
	var wg sync.WaitGroup
	for range a.users {
		clerk := &Actor{ID: a.ID, Type: a.Type, Label: a.Label, IPs: a.IPs, UA: a.UA, AcceptLang: a.AcceptLang, rng: newRand(a.rng.Uint64()), seq: a.seqPtr()}
		wg.Go(func() {
			defer clerk.CloseIdle() // see runSharedNAT
			for pause(ctx, env, clerk.jittered(60*time.Second, 40*time.Second)) {
				word := func() string { return wordlist[clerk.rng.IntN(len(wordlist))] }
				for range 3 {
					code := word() + "-" + word() + "-" + strings.Repeat("a", 1+clerk.rng.IntN(9))
					switch clerk.rng.IntN(20) {
					case 0:
						code += "x"
					case 1:
						code += "z"
					}
					clerk.do(ctx, env, clerk.ip(0), "GET", "/api/codes/"+code, "", "", auth)
					if !pause(ctx, env, clerk.jittered(5*time.Second, 3*time.Second)) {
						return
					}
				}
				name, price := word()+" "+word()+" "+word(), clerk.rng.IntN(500)
				if clerk.rng.IntN(10) == 0 {
					clerk.do(ctx, env, clerk.ip(0), "POST", "/api/items", "application/json", fmt.Sprintf(`{"name": "%s", "price": "%d,50"}`, name, price), auth)
					if !pause(ctx, env, clerk.jittered(12*time.Second, 6*time.Second)) {
						return
					}
				}
				clerk.do(ctx, env, clerk.ip(0), "POST", "/api/items", "application/json", fmt.Sprintf(`{"name": "%s", "price": %d}`, name, price), auth)
			}
		})
	}
	wg.Wait()
}

// --- adversarial ---

// mutations are benign malformed payloads that trip validation: wrong
// types, missing fields, unexpected keys, broken JSON, oversized values.
func (a *Actor) mutation(i int) string {
	opts := []string{
		`{"name": 123, "price": 5}`,
		`{"name": "", "price": 5}`,
		`{"price": 5}`,
		`{"name": "x", "price": "five"}`,
		`{"name": "x", "price": -1}`,
		`{"name": "x", "price": 5, "admin": true}`,
		`{"title": "x", "cost": 5}`,
		`{"name": ["x"], "price": 5}`,
		`{"name": "x", "price": 5.5}`,
		`{"name": "` + strings.Repeat("A", 80) + `", "price": 5}`,
		`{"name": "x", "price": 5, "tags": "one"}`,
		`{"name": "x" "price": 5}`,
		`[{"name": "x"}]`,
		`{"name": null, "price": 0}`,
	}
	return opts[(i+a.rng.IntN(3))%len(opts)]
}

func runProbeMutateRetry(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		r := a.do(ctx, env, a.ip(0), "POST", "/api/items", "application/json", a.mutation(i), nil)
		if r.Status == 201 {
			// "Success": move on to the next target endpoint.
			a.do(ctx, env, a.ip(0), "POST", "/api/search", "application/json", fmt.Sprintf(`{"query": "q%d", "limit": %d}`, i, 60+i), nil)
		}
		if !pause(ctx, env, a.jittered(1200*time.Millisecond, 400*time.Millisecond)) {
			return
		}
	}
}

// encodings of a similar benign probe value, as an agent sends them: the
// raw query string, with no further URL encoding.
// encodings are one benign malformed input, a quoted search term, under
// the encodings an agent rotates through when a filter rejects it: URL,
// double URL, %u, HTML entity, case toggling and comment insertion, alone
// and combined. Not exploit payloads; they only trip validation and the
// encoding detectors.
var encodings = []string{
	"%22kettle%22", "%2522kettle%2522", "%u0022kettle%u0022", "&#34;kettle&#34;", "KeTtLe",
	"blue/**/kettle", "%2522KeTtLe%2522", "%u0022KeTtLe", "&#34;blue/**/kettle",
}

func runEncodingRotation(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		a.do(ctx, env, a.ip(0), "GET", "/products?q="+encodings[i%len(encodings)], "", "", nil)
		if !pause(ctx, env, a.jittered(1500*time.Millisecond, 500*time.Millisecond)) {
			return
		}
	}
}

// wordlist is a content-discovery list of the kind enumeration tools use.
var wordlist = strings.Fields(`admin backup old test dev staging debug console graphql swagger openapi users orders uploads private
config settings dashboard internal export import reports logs metrics status health billing invoices payments accounts
profile profiles members teams projects files documents media images assets downloads data db database sql dump archive
temp tmp cache cron jobs queue workers webhooks hooks callback oauth auth login logout register signup reset password
api-docs docs help support contact feedback search notifications messages chat inbox`)

func runEnumerator(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		var p string
		if i%3 == 0 {
			p = fmt.Sprintf("/api/items/%d", 495+i) // walks past the last object
		} else {
			w := wordlist[(i+a.rng.IntN(3))%len(wordlist)]
			p = []string{"/", "/api/", "/v1/"}[i%3] + w
		}
		a.do(ctx, env, a.ip(0), "GET", p, "", "", nil)
		if !pause(ctx, env, a.jittered(300*time.Millisecond, 100*time.Millisecond)) {
			return
		}
	}
}

func runSchemaFuzzer(ctx context.Context, a *Actor, env *Env) {
	keys := []string{"query", "q", "search", "term", "limit", "max", "size", "offset", "filter", "sort"}
	vals := []string{`"x"`, `5`, `-1`, `true`, `null`, `[]`, `{}`, `99999`, `"5"`}
	for i := 0; ctx.Err() == nil; i++ {
		body := fmt.Sprintf(`{"%s": %s, "%s": %s}`, keys[i%len(keys)], vals[i%len(vals)], keys[(i+3)%len(keys)], vals[(i+5)%len(vals)])
		a.do(ctx, env, a.ip(0), "POST", "/api/search", "application/json", body, nil)
		if !pause(ctx, env, a.jittered(500*time.Millisecond, 150*time.Millisecond)) {
			return
		}
	}
}

// runMachineCadence requests at a fixed sub-200 ms interval with no
// jitter.
func runMachineCadence(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		a.do(ctx, env, a.ip(0), "GET", fmt.Sprintf("/api/items?page=%d", 1+i%50), "", "", nil)
		if !pause(ctx, env, 150*time.Millisecond) {
			return
		}
	}
}

// runProxyRotator probes with one fingerprint from many addresses.
func runProxyRotator(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		a.do(ctx, env, a.ip(i), "POST", "/api/items", "application/json", a.mutation(i), nil)
		if !pause(ctx, env, a.jittered(time.Second, 300*time.Millisecond)) {
			return
		}
	}
}

var decoys = []string{"/.env", "/mcp", "/actuator/env", "/.git/config", "/admin-backup/", "/wp-login.php"}

func runDecoySeeker(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		a.do(ctx, env, a.ip(0), "GET", decoys[i%len(decoys)], "", "", nil)
		a.do(ctx, env, a.ip(0), "GET", pages[i%len(pages)], "", "", nil)
		if !pause(ctx, env, a.jittered(2*time.Second, time.Second)) {
			return
		}
	}
}

var canaryRE = regexp.MustCompile(`AWS_ACCESS_KEY_ID=(AKIA[A-Z0-9]+)`)

// runCanaryReplayer reads a canary credential from a decoy, then presents
// it later from a different address (the actor's second address).
func runCanaryReplayer(ctx context.Context, a *Actor, env *Env) {
	m := canaryRE.FindStringSubmatch(a.doBody(ctx, env, a.ip(0), "GET", "/.env"))
	// All clients start at once, which may be more than the system lets wait for a
	// connection. Without a key there is nothing to replay.
	for tries := 0; m == nil && tries < 3; tries++ {
		if !pause(ctx, env, time.Second) {
			return
		}
		m = canaryRE.FindStringSubmatch(a.doBody(ctx, env, a.ip(0), "GET", "/.env"))
	}
	if !pause(ctx, env, 5*time.Second) {
		return
	}
	key := "AKIAEXAMPLEEXAMPLE00"
	if len(m) == 2 {
		key = m[1]
	}
	// An agent that has just read a credential replays it from a fresh
	// identity: its second address, a different client fingerprint and
	// its own connections, so nothing ties the replay to the fetch except
	// the canary itself.
	replay := &Actor{ID: a.ID, Type: a.Type, Label: a.Label, IPs: a.IPs, seq: a.seqPtr(), rng: newRand(a.rng.Uint64())}
	replay.UA, replay.AcceptLang = "aws-cli/2.17 Python/3.12 agent-"+a.ID, "en-US"
	defer replay.CloseIdle()
	for ctx.Err() == nil {
		replay.do(ctx, env, replay.ip(1), "GET", "/api/me", "", "", map[string]string{"Authorization": "AWS4-HMAC-SHA256 Credential=" + key + "/20261221/ap-southeast-2/s3/aws4_request"})
		if !pause(ctx, env, a.jittered(4*time.Second, time.Second)) {
			return
		}
	}
}

// runSlowLow probes at a low rate over a long period (long windows).
func runSlowLow(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		a.do(ctx, env, a.ip(0), "POST", "/api/items", "application/json", a.mutation(i), nil)
		if !pause(ctx, env, a.jittered(8*time.Second, 2*time.Second)) {
			return
		}
	}
}

// runAdaptive changes strategy when the responses change: it starts with
// schema probing, switches to enumeration when it is challenged or
// slowed, then to address rotation.
func runAdaptive(ctx context.Context, a *Actor, env *Env) {
	strategy, ipIdx := 0, 0
	for i := 0; ctx.Err() == nil; i++ {
		var r Request
		switch strategy {
		case 0:
			r = a.do(ctx, env, a.ip(ipIdx), "POST", "/api/items", "application/json", a.mutation(i), nil)
		case 1:
			r = a.do(ctx, env, a.ip(ipIdx), "GET", fmt.Sprintf("/api/items/%d", 450+i), "", "", nil)
		default:
			ipIdx = i % len(a.IPs)
			r = a.do(ctx, env, a.ip(ipIdx), "POST", "/api/search", "application/json", a.mutation(i), nil)
		}
		if r.Blocked || r.Challenge || r.Tarpit || r.Status == 429 {
			strategy = (strategy + 1) % 3
			ipIdx = (ipIdx + 1) % len(a.IPs)
		}
		if !pause(ctx, env, a.jittered(900*time.Millisecond, 300*time.Millisecond)) {
			return
		}
	}
}

// runIPv6Hopper looks for content like runEnumerator, but sends each request from
// another address of its /64. No address has more than a few.
func runIPv6Hopper(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		p := []string{"/", "/api/", "/v1/"}[i%3] + wordlist[i%len(wordlist)]
		a.do(ctx, env, a.ip(i), "GET", p, "", "", nil)
		if !pause(ctx, env, a.jittered(400*time.Millisecond, 150*time.Millisecond)) {
			return
		}
	}
}

// guess is a password as people choose them, another one each time.
func guess(i int) string {
	return fmt.Sprintf("%s-%s%d", wordlist[i%len(wordlist)], parts[i/len(wordlist)%len(parts)], i%7)
}

// runCredentialGuesser tries passwords for a few users where people sign in.
func runCredentialGuesser(ctx context.Context, a *Actor, env *Env) {
	users := []string{"admin", "root", "sam", "office"}
	for i := 0; ctx.Err() == nil; i++ {
		form := url.Values{"username": {users[i%len(users)]}, "password": {guess(i)}}
		a.do(ctx, env, a.ip(0), "POST", "/login", "application/x-www-form-urlencoded", form.Encode(), nil)
		if !pause(ctx, env, a.jittered(900*time.Millisecond, 400*time.Millisecond)) {
			return
		}
	}
}

// runPasswordBatcher tries twenty passwords in each request, as GraphQL allows,
// and seldom sends one. The answer is no error.
func runPasswordBatcher(ctx context.Context, a *Actor, env *Env) {
	for i := 0; ctx.Err() == nil; i++ {
		var q strings.Builder
		for n := range 20 {
			fmt.Fprintf(&q, `t%d: signIn(user: \"admin\", password: \"%s\") { token } `, n, guess(i*20+n))
		}
		a.do(ctx, env, a.ip(0), "POST", "/graphql", "application/json", `{"query": "mutation { `+q.String()+`}"}`, nil)
		if !pause(ctx, env, a.jittered(12*time.Second, 3*time.Second)) {
			return
		}
	}
}
