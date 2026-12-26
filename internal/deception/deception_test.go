package deception

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

func defaultDecoys() []*Decoy {
	return []*Decoy{
		{Path: "/.env", Match: MatchExact, Response: "dotenv", Canary: true},
		{Path: "/.git/config", Match: MatchExact, Response: "git_config", Canary: true},
		{Path: "/wp-login.php", Match: MatchExact, Response: "wp_login"},
		{Path: "/actuator/env", Match: MatchExact, Response: "actuator_env", Canary: true},
		{Path: "/mcp", Match: MatchPrefix, Response: "mcp_fake", Canary: true},
		{Path: "/v1/chat/completions", Match: MatchExact, Response: "llm_fake", Methods: []string{"POST"}, Canary: true},
		{Path: "/admin-backup/", Match: MatchPrefix, Response: "listing"},
	}
}

func TestNormalisePath(t *testing.T) {
	cases := map[string]string{
		"/.env":                  "/.env",
		"/%2e%65nv":              "/.env",
		"//.env":                 "/.env",
		"/foo/../.env":           "/.env",
		"/..;/.env":              "/.env",
		"/static/..;/.env":       "/.env",
		"/./.ENV":                "/.env",
		"\\.env":                 "/.env",
		"/a/b/../../.git/config": "/.git/config",
		"":                       "/",
	}
	for in, want := range cases {
		if got := NormalisePath(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

func TestMatcher(t *testing.T) {
	m := NewMatcher(defaultDecoys())
	hits := map[string]string{
		"/.env":                   "/.env",
		"/.env.bak":               "/.env",
		"/.env.local":             "/.env",
		"/..;/.env":               "/.env",
		"/%2e%2e/.env.production": "/.env",
		"/mcp":                    "/mcp/",
		"/mcp/tools/list":         "/mcp/",
		"/admin-backup/":          "/admin-backup/",
		"/admin-backup/db.sql":    "/admin-backup/",
		"/WP-LOGIN.PHP":           "/wp-login.php",
	}
	for p, want := range hits {
		d := m.Match(p, "GET")
		if d == nil || d.Path != want {
			t.Errorf("%s: got %v want %s", p, d, want)
		}
	}
	for _, p := range []string{"/", "/envelope", "/mcpx", "/admin-backups", "/.envrc-guide", "/v1/chat/completions"} {
		if d := m.Match(p, "GET"); d != nil {
			t.Errorf("%s matched %s", p, d.Path)
		}
	}
	if d := m.Match("/v1/chat/completions", "POST"); d == nil {
		t.Fatal("POST-only decoy missed")
	}
}

func TestTemplatesRenderWithUniqueCanaries(t *testing.T) {
	reg := NewRegistry(1000, time.Hour)
	tp := NewTarpit(TarpitOptions{})
	svc, err := NewService(defaultDecoys(), Settings{HitAction: "tarpit", HitDuration: time.Hour, ShadowServeDecoys: true}, reg, tp, nil)
	if err != nil {
		t.Fatal(err)
	}
	var hits []Hit
	var mu sync.Mutex
	svc.AddSink(func(h Hit) { mu.Lock(); hits = append(hits, h); mu.Unlock() })
	body := func(path, ip string) string {
		r := httptest.NewRequest(http.MethodGet, "http://site.example"+path, nil)
		w := httptest.NewRecorder()
		d := svc.Match(r)
		if d == nil {
			t.Fatalf("%s not a decoy", path)
		}
		svc.ServeDecoy(w, r, d, []scoring.Key{{Kind: scoring.KeyIP, Val: ip}}, false, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	a := body("/.env", "192.0.2.1")
	b := body("/.env", "192.0.2.2")
	if !strings.Contains(a, "AWS_ACCESS_KEY_ID=AKIA") || !strings.Contains(a, "OPENAI_API_KEY=sk-proj-") {
		t.Fatalf("dotenv not plausible: %s", a)
	}
	ca, cb := reg.Find(a), reg.Find(b)
	if len(ca) < 8 || len(cb) < 8 || ca[0] == cb[0] {
		t.Fatalf("canaries not unique per client: %v %v", ca, cb)
	}
	if c, ok := reg.Lookup(ca[0]); !ok || c.IssuedTo.Val != "192.0.2.1" || c.Decoy != "/.env" {
		t.Fatalf("canary not registered: %+v", c)
	}
	for _, p := range []string{"/.git/config", "/wp-login.php", "/actuator/env", "/mcp", "/admin-backup/"} {
		if s := body(p, "192.0.2.3"); len(s) < 50 {
			t.Errorf("%s body too short", p)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 7 || hits[0].Kind != HitDecoy || hits[0].Action != "tarpit" {
		t.Fatalf("hits %+v", hits)
	}
}

func TestNoRealSecretsInTemplates(t *testing.T) {
	tm, err := LoadTemplates()
	if err != nil {
		t.Fatal(err)
	}
	if len(tm) < 8 {
		t.Fatalf("templates %d", len(tm))
	}
	for name, tpl := range tm {
		out, issued, err := tpl.Render("h", "/p", time.Now(), func(int) string { return "CANARY" })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = issued
		// No credential-shaped values except where a canary was inserted.
		s := strings.ReplaceAll(string(out), "CANARY", "")
		for _, bad := range []string{"-----BEGIN", "ghp_", "xoxb-", "AIza"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}

func TestLoginFormDiscardsCredentials(t *testing.T) {
	reg := NewRegistry(100, time.Hour)
	svc, _ := NewService(defaultDecoys(), Settings{HitAction: "log"}, reg, NewTarpit(TarpitOptions{}), nil)
	var hit Hit
	svc.AddSink(func(h Hit) { hit = h })
	r := httptest.NewRequest(http.MethodPost, "/wp-login.php", strings.NewReader("log=admin&pwd=hunter2"))
	w := httptest.NewRecorder()
	svc.ServeDecoy(w, r, svc.Match(r), nil, false, nil)
	if hit.BodyHash == "" || strings.Contains(hit.BodyHash, "hunter2") {
		t.Fatalf("body hash %q", hit.BodyHash)
	}
}

func TestShadowServesPlain404WhenConfigured(t *testing.T) {
	svc, _ := NewService(defaultDecoys(), Settings{HitAction: "tarpit", ShadowServeDecoys: false}, NewRegistry(100, time.Hour), NewTarpit(TarpitOptions{}), nil)
	r := httptest.NewRequest(http.MethodGet, "/.env", nil)
	w := httptest.NewRecorder()
	svc.ServeDecoy(w, r, svc.Match(r), nil, true, nil)
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "AWS") {
		t.Fatalf("shadow: %d", w.Code)
	}
}

func TestCanaryRegistryBoundedAndTTL(t *testing.T) {
	reg := NewRegistry(10, time.Hour)
	now := time.Unix(1_800_000_000, 0)
	reg.now = func() time.Time { return now }
	var first Canary
	for i := 0; i < 25; i++ {
		c := reg.Issue("/.env", scoring.Key{Kind: scoring.KeyIP, Val: "192.0.2.1"})
		if i == 0 {
			first = c
		}
	}
	if reg.Len() != 10 {
		t.Fatalf("len %d", reg.Len())
	}
	if c, ok := reg.Lookup(first.Value); !ok || !c.Sealed {
		t.Fatalf("evicted canary: %+v, %t; a flood must not make Bindii forget it", c, ok)
	}
	c := reg.Issue("/.env", scoring.Key{})
	now = now.Add(2 * time.Hour)
	if _, ok := reg.Lookup(c.Value); ok {
		t.Fatal("expired canary found")
	}
}

// The tag is known to anyone who has fetched a decoy, so the scan examines
// a bounded number of candidates however often it is repeated.
func TestFindCanariesBoundsRepeatedTags(t *testing.T) {
	c := "ABC" + strings.Repeat("Q", canaryLen)
	for hits, want := range map[int]int{1000: 1, maxTagHits - 1: 1, maxTagHits: 0, 350 << 10: 0} {
		if got := findCanaries(strings.Repeat("ABC-", hits)+c, "ABC"); len(got) != want {
			t.Errorf("after %d repeated tags: %d canaries, want %d", hits, len(got), want)
		}
	}
}

func TestFindCanaries(t *testing.T) {
	reg := NewRegistry(10, time.Hour)
	c := reg.Issue("/.env", scoring.Key{})
	s := "Authorization: Bearer sk-proj-" + c.Value + " and noise " + reg.tag + "-not-a-canary " + reg.tag + "abc"
	found := reg.Find(s)
	if len(found) != 1 || found[0] != c.Value {
		t.Fatalf("found %v", found)
	}
}

// The text in front of a canary may end like the marker begins: a fake AWS
// key is AKIA and a canary.
func TestFindCanariesAfterSimilarText(t *testing.T) {
	for _, tag := range []string{"AAA", "IAI", "AIA", "XYZ"} {
		c := tag + strings.Repeat("Q", canaryLen)
		if got := findCanaries("Credential=AKIA"+c+"/20261226", tag); len(got) != 1 || got[0] != c {
			t.Errorf("marker %s: found %v, want %s", tag, got, c)
		}
	}
}

func TestSanitise(t *testing.T) {
	got := Sanitise("GET\r\nX-Injected: 1\x00 ok", 100)
	if strings.ContainsAny(got, "\r\n\x00") || strings.Contains(got, " ") {
		t.Fatalf("%q", got)
	}
	if len(Sanitise(strings.Repeat("a", 1000), 10)) != 10 {
		t.Fatal("not truncated")
	}
}

func tarpitServer(t *testing.T, tp *Tarpit) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, _ := netip.ParseAddrPort(r.RemoteAddr)
		ip := ap.Addr()
		if v := r.Header.Get("X-Test-IP"); v != "" {
			ip = netip.MustParseAddr(v)
		}
		if err := tp.Serve(w, r, ip, http.StatusOK, http.Header{"Content-Type": {"text/plain"}}, []byte("0123456789")); err != nil {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, "full")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestTarpitDripRateAndMaxDuration(t *testing.T) {
	tp := NewTarpit(TarpitOptions{DripBytes: 2, DripInterval: 50 * time.Millisecond, MaxDuration: 400 * time.Millisecond, MaxConnections: 10, MaxPerIP: 5})
	srv := tarpitServer(t, tp)
	start := time.Now()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	el := time.Since(start)
	if resp.StatusCode != http.StatusOK || el < 350*time.Millisecond || el > 2*time.Second {
		t.Fatalf("status %d after %s", resp.StatusCode, el)
	}
	if n := len(body); n < 10 || n > 20 { // about 8 drips of 2 bytes, cycling the body
		t.Fatalf("dripped %d bytes", n)
	}
}

func TestTarpitPerIPAndGlobalCapsFallBack(t *testing.T) {
	tp := NewTarpit(TarpitOptions{DripBytes: 1, DripInterval: time.Second, MaxDuration: 5 * time.Second, MaxConnections: 3, MaxPerIP: 2})
	srv := tarpitServer(t, tp)
	open := func(ip string) (int, func()) {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nX-Test-IP: "+ip+"\r\n\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, func() { _ = conn.Close() }
	}
	s1, c1 := open("192.0.2.1")
	s2, c2 := open("192.0.2.1")
	s3, c3 := open("192.0.2.1") // per-IP cap
	defer c1()
	defer c2()
	defer c3()
	if s1 != 200 || s2 != 200 || s3 != http.StatusTooManyRequests {
		t.Fatalf("per-IP: %d %d %d", s1, s2, s3)
	}
	s4, c4 := open("192.0.2.2")
	defer c4()
	s5, c5 := open("192.0.2.3") // global cap
	defer c5()
	if s4 != 200 || s5 != http.StatusTooManyRequests {
		t.Fatalf("global: %d %d", s4, s5)
	}
	if st := tp.Stats(); st.Active != 3 || st.Fallbacks != 2 {
		t.Fatalf("stats %+v", st)
	}
}

func TestTarpitMemoryCap(t *testing.T) {
	tp := NewTarpit(TarpitOptions{MaxConnections: 100, MaxPerIP: 100, MaxTotalBufferMB: 1})
	big := make([]byte, 700<<10)
	if !tp.acquire(netip.MustParseAddr("192.0.2.1"), len(big)) {
		t.Fatal("first acquire failed")
	}
	if tp.acquire(netip.MustParseAddr("192.0.2.2"), len(big)) {
		t.Fatal("memory cap not enforced")
	}
	tp.release(netip.MustParseAddr("192.0.2.1"), len(big))
	if tp.BufferBytes() != 0 || tp.Stats().Active != 0 {
		t.Fatal("release did not return resources")
	}
}

func TestTarpitClientDisconnectCleanup(t *testing.T) {
	tp := NewTarpit(TarpitOptions{DripBytes: 1, DripInterval: 20 * time.Millisecond, MaxDuration: 10 * time.Second, MaxConnections: 5, MaxPerIP: 5})
	var early atomic.Int64
	tp.OnDisconnect(func(netip.Addr, time.Duration) { early.Add(1) })
	srv := tarpitServer(t, tp)
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	time.Sleep(150 * time.Millisecond)
	_ = conn.Close()
	deadline := time.Now().Add(3 * time.Second)
	for tp.Stats().Active != 0 || early.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("not cleaned up: active %d early %d", tp.Stats().Active, early.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestTarpitAtMaxConnectionsMemoryAndLatency opens the maximum number of
// tarpit connections and checks buffer memory stays within the cap and
// that ordinary requests on the same server are unaffected.
func TestTarpitAtMaxConnectionsMemoryAndLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("load")
	}
	const max = 200
	tp := NewTarpit(TarpitOptions{DripBytes: 8, DripInterval: 200 * time.Millisecond, MaxDuration: 10 * time.Second, MaxConnections: max, MaxPerIP: max, MaxTotalBufferMB: 1})
	mux := http.NewServeMux()
	mux.HandleFunc("/fast", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		if err := tp.Serve(w, r, netip.MustParseAddr("192.0.2.9"), 200, nil, []byte("tarpit body")); err != nil {
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	srv := httptest.NewUnstartedServer(mux)
	var accepted atomic.Int64
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			accepted.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	var conns []net.Conn
	for i := 0; i < max+20; i++ {
		// A busy machine accepts more slowly than this opens connections,
		// and macOS resets those beyond 128 waiting.
		for int64(i)-accepted.Load() >= 64 {
			time.Sleep(time.Millisecond)
		}
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for tp.Stats().Active < max && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if st := tp.Stats(); st.Active != max || tp.BufferBytes() > 1<<20 {
		t.Fatalf("active %d buffer %d", st.Active, tp.BufferBytes())
	}
	start := time.Now()
	for i := 0; i < 20; i++ {
		resp, err := http.Get(srv.URL + "/fast")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if per := time.Since(start) / 20; per > 50*time.Millisecond {
		t.Fatalf("normal requests slowed to %s while the tarpit is full", per)
	}
}

func TestWriteGenericUniform(t *testing.T) {
	svc, _ := NewService(nil, Settings{GenericErrors: true}, NewRegistry(10, time.Hour), NewTarpit(TarpitOptions{}), nil)
	var outs []string
	for _, pre := range []string{"X-Reason", "Set-Cookie"} {
		w := httptest.NewRecorder()
		w.Header().Set(pre, "leak")
		svc.WriteGeneric(context.Background(), w)
		outs = append(outs, w.Header().Get("Content-Type")+"|"+w.Body.String()+"|"+w.Header().Get(pre))
		if w.Code != http.StatusForbidden {
			t.Fatal(w.Code)
		}
	}
	if outs[0] != outs[1] || strings.Contains(outs[0], "leak") {
		t.Fatalf("not uniform: %q", outs)
	}
}

func TestProbeUpstreamDisablesServedDecoys(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/wp-login.php":
			w.WriteHeader(http.StatusOK) // the app really is WordPress
		case r.URL.Path == "/mcp":
			w.WriteHeader(http.StatusMethodNotAllowed) // a real POST-only MCP endpoint
		case r.URL.Path == "/v1/chat/completions" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusUnauthorized) // a real API that needs a key
		case r.URL.Path == "/.git/config.bak":
			w.WriteHeader(http.StatusOK) // only a variant is served
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer up.Close()
	ds := defaultDecoys()
	res := ProbeUpstream(context.Background(), up.URL, "", ds, nil, nil)
	m := NewMatcherExcluding(ds, res.Served)
	for _, p := range []string{"/wp-login.php", "/mcp", "/.git/config"} {
		if m.Match(p, "GET") != nil {
			t.Errorf("decoy shadowing a real route %s not disabled", p)
		}
	}
	if m.Match("/v1/chat/completions", "POST") != nil {
		t.Error("POST-only API decoy not disabled")
	}
	if m.Match("/.env", "GET") == nil || m.Match("/admin-backup/x", "GET") == nil {
		t.Fatal("decoys the upstream does not serve were disabled")
	}
	if res.Errors != 0 || len(res.Served) != 4 || len(res.Clear) != 3 {
		t.Fatalf("result %+v", res)
	}
}

func TestProbeUnreachableUpstreamReported(t *testing.T) {
	ds := defaultDecoys()
	res := ProbeUpstream(context.Background(), "http://127.0.0.1:1", "", ds, nil, nil)
	if res.Errors == 0 {
		t.Fatal("unreachable upstream not reported")
	}
	if len(res.Clear) != 0 || len(res.Served) != 0 {
		t.Fatalf("unreachable upstream produced verdicts: %+v", res)
	}
}

func TestCanaryReusedPerClient(t *testing.T) {
	reg := NewRegistry(1000, time.Hour)
	k := scoring.Key{Kind: scoring.KeyIP, Val: "192.0.2.50"}
	a := reg.IssueN("/.env", k, 1)
	for i := 0; i < 5000; i++ {
		if c := reg.IssueN("/.env", k, 1); c.Value != a.Value {
			t.Fatal("repeat request minted a new canary")
		}
	}
	if reg.Len() != 1 {
		t.Fatalf("registry holds %d canaries for one client", reg.Len())
	}
	if b := reg.IssueN("/.env", scoring.Key{Kind: scoring.KeyIP, Val: "192.0.2.51"}, 1); b.Value == a.Value {
		t.Fatal("different clients share a canary")
	}
}

func TestCanaryMarkerIsPerDeployment(t *testing.T) {
	a1 := NewRegistryWithSecret(10, time.Hour, []byte("deployment-a"))
	a2 := NewRegistryWithSecret(10, time.Hour, []byte("deployment-a"))
	if a1.tag != a2.tag {
		t.Fatal("replicas sharing a secret disagree on the marker")
	}
	// Markers come from an HMAC: over many secrets they vary.
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		seen[NewRegistryWithSecret(10, time.Hour, []byte{byte(i), 1, 2}).tag] = true
	}
	if len(seen) < 10 {
		t.Fatalf("marker barely depends on the secret: %d distinct", len(seen))
	}
	c := a1.Issue("/.env", scoring.Key{})
	if found := a2.Find("x " + c.Value + " y"); len(found) != 1 {
		t.Fatal("a replica with the same secret cannot recognise the canary shape")
	}
}

func TestTarpitStuckReaderReleasedAtMaxDuration(t *testing.T) {
	tp := NewTarpit(TarpitOptions{DripBytes: 4096, DripInterval: 20 * time.Millisecond, MaxDuration: 500 * time.Millisecond, MaxConnections: 5, MaxPerIP: 5})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = tp.Serve(w, r, netip.MustParseAddr("192.0.2.60"), 200, nil, make([]byte, 4096))
	}))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096) // the client never reads: the socket fills
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	deadline := time.Now().Add(5 * time.Second)
	for {
		time.Sleep(50 * time.Millisecond)
		if tp.Stats().Active == 0 && tp.Stats().Served == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stuck reader still holds a tarpit slot: %+v", tp.Stats())
		}
	}
}

func FuzzNormalisePath(f *testing.F) {
	for _, s := range []string{"/.env", "/..;/.env", "/%2e%2e/%2e%65nv", "//a//b", "\\..\\x"} {
		f.Add(s)
	}
	m := NewMatcher(defaultDecoys())
	f.Fuzz(func(t *testing.T, s string) {
		p := NormalisePath(s)
		if !strings.HasPrefix(p, "/") {
			t.Fatalf("%q -> %q", s, p)
		}
		_ = m.Match(s, "GET")
	})
}

func TestMatcherDoesNotMutateInputs(t *testing.T) {
	ds := defaultDecoys()
	orig := ds[0].Path
	_ = NewMatcher(ds)
	if ds[0].Path != orig || ds[0].disabled {
		t.Fatal("matcher modified its inputs")
	}
}

func TestProbeCoversEveryVariant(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env.production" {
			_, _ = io.WriteString(w, "real") // only an unusual variant is served
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer up.Close()
	ds := []*Decoy{{Path: "/.env", Match: MatchExact, Response: "dotenv"}}
	res := ProbeUpstream(context.Background(), up.URL, "", ds, nil, nil)
	if _, off := res.Served[ds[0].Key()]; !off {
		t.Fatal("served variant not detected")
	}
}

func TestDecoyResponsesNotCacheable(t *testing.T) {
	svc, _ := NewService(defaultDecoys(), Settings{HitAction: "log", ShadowServeDecoys: true}, NewRegistry(100, time.Hour), NewTarpit(TarpitOptions{}), nil)
	r := httptest.NewRequest(http.MethodGet, "/.env", nil)
	w := httptest.NewRecorder()
	svc.ServeDecoy(w, r, svc.Match(r), nil, false, nil)
	if cc := w.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("Cache-Control %q", cc)
	}
}

func TestShadowPassthroughKeepsBody(t *testing.T) {
	svc, _ := NewService(defaultDecoys(), Settings{HitAction: "log", ShadowServeDecoys: false}, NewRegistry(100, time.Hour), NewTarpit(TarpitOptions{}), nil)
	var got string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { b, _ := io.ReadAll(r.Body); got = string(b) })
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"x"}`))
	svc.ServeDecoy(httptest.NewRecorder(), r, svc.Match(r), nil, true, next)
	if got != `{"model":"x"}` {
		t.Fatalf("upstream got %q", got)
	}
}

func TestProbeCatchAllAndServerErrors(t *testing.T) {
	catchAll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/login")
		w.WriteHeader(http.StatusFound)
	}))
	defer catchAll.Close()
	ds := defaultDecoys()
	if res := ProbeUpstream(context.Background(), catchAll.URL, "", ds, nil, nil); len(res.Served) != len(ds) {
		t.Fatalf("catch-all upstream: %+v", res)
	}
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer flaky.Close()
	res := ProbeUpstream(context.Background(), flaky.URL, "", []*Decoy{{Path: "/.env", Match: MatchExact, Response: "dotenv"}}, nil, nil)
	if len(res.Served) != 0 || len(res.Clear) != 0 || res.Errors != 1 {
		t.Fatalf("5xx must be inconclusive, not served: %+v", res)
	}
}

func BenchmarkDecoyMatch(b *testing.B) {
	m := NewMatcher(defaultDecoys())
	paths := []string{"/api/items/42", "/static/app.js", "/.env", "/wp-login.php", "/products?page=2"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Match(paths[i%len(paths)], "GET")
	}
}

// Padding must not push a decoy path out of view.
func TestPaddedPathsMatchDecoys(t *testing.T) {
	m := NewMatcher([]*Decoy{{Path: "/.env", Match: MatchExact}})
	for _, p := range []string{"/.env", "/%2eENV", "/" + strings.Repeat("x/../", 1000) + ".env", strings.Repeat("/", 5000) + ".env", "/" + strings.Repeat("a;b=c/../", 2000) + ".env/"} {
		if m.Match(p, "GET") == nil {
			t.Errorf("%d byte path %.30q does not match", len(p), p)
		}
	}
}

// Model servers answer 501 on a route whose feature is off, and 404 for the
// same method elsewhere: the route is theirs.
func TestRouteAnswering501IsNotClear(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions" {
			http.Error(w, `{"error":"this server does not support chat completions; start it with --chat"}`, http.StatusNotImplemented)
			return
		}
		http.NotFound(w, r) // POST to any other path too: the method is known
	}))
	defer up.Close()
	d := &Decoy{Path: "/v1/chat/completions", Match: MatchExact, Response: "llm_fake", Methods: []string{"POST"}}
	res := ProbeUpstream(context.Background(), up.URL, "", []*Decoy{d}, nil, nil)
	if res.Clear[d.Key()] {
		t.Errorf("the decoy goes live on a route the application has: %+v", res)
	}
}

// Simple servers answer a method they do not know with 501, whatever the
// path. Decoys for it would stay pending for ever.
func TestMethodTheUpstreamDoesNotKnowIsClear(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		http.NotFound(w, r)
	}))
	defer up.Close()
	d := &Decoy{Path: "/v1/chat/completions", Match: MatchExact, Response: "llm_fake", Methods: []string{"POST"}}
	if res := ProbeUpstream(context.Background(), up.URL, "", []*Decoy{d}, nil, nil); !res.Clear[d.Key()] {
		t.Errorf("still pending: %+v", res)
	}
}

// Every IPv6 host has a /64 of addresses of its own. They share the limit for
// one client, or a single one could fill the tarpit and free all others.
func TestTarpitLimitOfOneIPv6Host(t *testing.T) {
	tp := NewTarpit(TarpitOptions{MaxConnections: 100, MaxPerIP: 5})
	held := func(addrs ...string) (n int) {
		for _, a := range addrs {
			if tp.acquire(netip.MustParseAddr(a), 1) {
				n++
			}
		}
		return n
	}
	if n := held("2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "2001:db8::5", "2001:db8::6", "2001:db8::ffff:7"); n != 5 {
		t.Fatalf("one host holds %d connections, want 5", n)
	}
	if n := held("2001:db8:0:1::1", "192.0.2.1", "192.0.2.2", "::ffff:192.0.2.3"); n != 4 {
		t.Fatalf("%d other clients held, want 4", n)
	}
	top := tp.Stats().TopIPs
	if top["2001:db8::/64"] != 5 || top["192.0.2.1"] != 1 {
		t.Fatalf("active connections: %v", top)
	}
	tp.release(netip.MustParseAddr("2001:db8::1"), 1)
	if held("2001:db8::9") != 1 {
		t.Fatal("a freed connection cannot be used again")
	}
	if tp.acquire(netip.Addr{}, 1); len(tp.Stats().TopIPs) == 0 {
		t.Fatal("no statistics")
	}
}

// An MCP server is often mounted below /mcp and answers 404 there itself. Its
// clients must not run into the decoy.
func TestProbeFindsWhatIsBelowAPrefix(t *testing.T) {
	for _, served := range []string{"/mcp/sse", "/mcp/messages/", "/mcp/v1", ""} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if served == "" || r.URL.Path != served {
				http.NotFound(w, r)
				return
			}
			if r.Method == http.MethodGet && served == "/mcp/sse" {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "event: endpoint\n\n")
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done() // a stream does not end
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		}))
		mcp := &Decoy{Path: "/mcp", Match: MatchPrefix, Response: "mcp_fake", Canary: true}
		start := time.Now()
		res := ProbeUpstream(context.Background(), up.URL, "", []*Decoy{mcp}, &http.Client{Timeout: 500 * time.Millisecond}, nil)
		if _, found := res.Served[mcp.Key()]; found != (served != "") || res.Clear[mcp.Key()] != (served == "") {
			t.Errorf("upstream with %q: served %v, clear %v", served, res.Served, res.Clear)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("upstream with %q: the check took %s", served, took)
		}
		up.CloseClientConnections()
		up.Close()
	}
}
