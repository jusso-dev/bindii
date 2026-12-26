package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// rawRequest sends raw bytes and returns the parsed response.
func rawRequest(t *testing.T, addr, raw string) (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, raw)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(b)
}

// An opaque request target ("x:http://host/path") has an empty URL.Path, so
// every stage and the router see "/", while the upstream is sent the opaque
// part verbatim: an absolute-form target for any path.
func TestOpaqueTargetIsRefused(t *testing.T) {
	var got atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.RequestURI + " path=" + r.URL.Path)
		if r.URL.Path == "/.env" || r.URL.Path == "/admin/users" {
			_, _ = io.WriteString(w, "REAL-APP "+r.URL.Path)
			return
		}
		_, _ = io.WriteString(w, "home")
	}))
	defer up.Close()
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer admin.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Proxy.Routes = []config.Route{
		{Host: "*", PathPrefix: "/", Upstream: up.URL},
		{Host: "*", PathPrefix: "/admin", Upstream: admin.URL},
	}
	srv, _ := startServer(t, cfg)
	addr := srv.Addrs()[0].String()

	if _, body := rawRequest(t, addr, "GET /.env HTTP/1.1\r\nHost: app\r\nUser-Agent: control\r\nX-Forwarded-For: 203.0.113.200\r\nConnection: close\r\n\r\n"); strings.Contains(body, "REAL-APP") {
		t.Fatalf("control: decoy path reached the upstream: %q", body)
	}
	hits := srv.Deception().Svc.Stats().DecoyHits["/.env"]
	for _, p := range []string{"/.env", "/admin/users"} {
		code, body := rawRequest(t, addr, "GET x:http://app"+p+" HTTP/1.1\r\nHost: app\r\nUser-Agent: other\r\nX-Forwarded-For: 203.0.113.201\r\nConnection: close\r\n\r\n")
		if strings.Contains(body, "REAL-APP") {
			t.Errorf("%s reached the upstream uninspected: %d %q (upstream saw %v), new decoy hits %d", p, code, body, got.Load(), srv.Deception().Svc.Stats().DecoyHits["/.env"]-hits)
		}
	}
}

// h2Raw is a minimal HTTP/2 client that never opens a flow-control window.
type h2Raw struct {
	fr  *http2.Framer
	enc *hpack.Encoder
	buf bytes.Buffer
	c   net.Conn
	id  uint32
}

func dialH2Raw(t *testing.T, addr string) *h2Raw {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) // #nosec G402 -- test
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = io.WriteString(c, http2.ClientPreface)
	h := &h2Raw{fr: http2.NewFramer(c, c), c: c, id: 1}
	h.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	h.enc = hpack.NewEncoder(&h.buf)
	if err := h.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); err != nil {
		t.Fatal(err)
	}
	return h
}

// status requests path and returns the status, then resets the stream
// without having accepted a byte of the body.
func (h *h2Raw) status(t *testing.T, path string) string {
	t.Helper()
	id := h.request(t, path)
	for {
		f, err := h.fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = h.fr.WriteSettingsAck()
			}
		case *http2.MetaHeadersFrame:
			if f.StreamID == id {
				_ = h.fr.WriteRSTStream(id, http2.ErrCodeCancel)
				return f.PseudoValue("status")
			}
		}
	}
}

// request asks for path, and returns the stream of the response.
func (h *h2Raw) request(t *testing.T, path string) uint32 {
	t.Helper()
	h.buf.Reset()
	for _, f := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "app"}, {":path", path}, {"user-agent", "agent"}} {
		_ = h.enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	id := h.id
	h.id += 2
	if err := h.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: h.buf.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		t.Fatal(err)
	}
	return id
}

// httputil.ReverseProxy panics with ErrAbortHandler when the body copy
// fails, and serve only runs observers on a normal return.
func TestAbortedResponsesAreRecorded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, strings.Repeat("<p>styled not found page</p>", 400)) // about 11 KB
	}))
	defer up.Close()
	cfg := identityConfig(t, up.URL) // with a TLS listener
	cfg.Inspection.Budget = config.Duration(50 * time.Millisecond)
	cfg.Scenarios.Budget = config.Duration(50 * time.Millisecond)
	cfg.Scenarios.Dirs, cfg.Scenarios.FeedDirs = nil, nil
	cfg.Deception.Enabled = false
	srv, rec := startServer(t, cfg)
	c := dialH2Raw(t, srv.Addrs()[1].String())
	defer func() { _ = c.c.Close() }()
	const n = 60 // agentic-rapid-enumeration fires at 30 distinct 404s
	for i := 0; i < n; i++ {
		if st := c.status(t, fmt.Sprintf("/probe-%c%c", 'a'+i%26, 'a'+i/26)); st != "404" {
			t.Fatalf("request %d: status %s", i, st)
		}
	}
	time.Sleep(500 * time.Millisecond)
	st := srv.Engine().Stats()
	if st.Requests != n {
		t.Fatalf("setup: %d requests", st.Requests)
	}
	if got := rec.count(); got != n {
		t.Fatalf("client learned %d statuses, but observers (scoring, scenarios, metrics, decision log) saw %d; scoring recorded %d, scenarios %d",
			n, got, srv.Scoring().Engine.Stats().Observed, srv.Scenarios().Engine.Stats().Events)
	}
}

// A reload that adds or changes an upstream keeps the old upstream's probe
// verdicts, so a live decoy shadows a route the new upstream serves.
func TestNewUpstreamIsProbed(t *testing.T) {
	old := httptest.NewServer(http.NotFoundHandler())
	defer old.Close()
	wp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-login.php" {
			_, _ = io.WriteString(w, "real wordpress")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer wp.Close()
	cfg := deceptionConfig(t, old.URL, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	srv, _ := startServer(t, cfg)
	waitFor(t, func() bool {
		for _, d := range srv.Deception().Svc.Decoys() {
			if off, _ := d.Disabled(); off {
				return false
			}
		}
		return true
	})
	cfg2 := cfg
	cfg2.Upstream.URL = wp.URL
	srv.reload(&cfg2)
	time.Sleep(time.Second) // ample time for a local probe
	base := "http://" + srv.Addrs()[0].String()
	if _, body := getAs(t, base, "/wp-login.php", "203.0.113.50", nil); body != "real wordpress" {
		_, next := getAs(t, base, "/", "203.0.113.50", nil)
		t.Fatalf("decoy shadows the new upstream's login page; the user is then flagged: %.60q", next)
	}
}

// Decoy (and tarpit) responses are Bindii's own 200s, yet they establish
// the session token sent with them. Five made-up tokens make the IP and the
// correlation key look shared, which drops their decoy history.
func TestDecoyResponsesDoNotEstablishSessions(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer up.Close()
	run := func(ip string, token func(i int) string) float64 {
		cfg := deceptionConfig(t, up.URL, config.ModeShadow)
		cfg.Deception.HitAction = "log"
		srv, _ := startServer(t, cfg)
		rec := &scoreRecorder{}
		srv.Engine().AddObserver(rec)
		base := "http://" + srv.Addrs()[0].String()
		for i := 0; i < 6; i++ {
			getAs(t, base, "/.env", ip, map[string]string{"Authorization": "Bearer " + token(i)})
		}
		waitFor(t, func() bool { return srv.Scoring().Engine.Stats().Observed >= 6 })
		getAs(t, base, "/account", ip, map[string]string{"Authorization": "Bearer " + token(99)})
		waitFor(t, func() bool { _, _, n := rec.last(); return n >= 7 })
		s, _, _ := rec.last()
		return s
	}
	honest := run("203.0.113.60", func(int) string { return "same" })
	churn := run("203.0.113.60", func(i int) string { return fmt.Sprintf("made-up-%d", i) })
	if honest < 60 {
		t.Fatalf("control: score %v after decoy hits", honest)
	}
	if churn < honest {
		t.Fatalf("score after 6 decoy hits: %v with one token, %v with invented tokens the application never accepted", honest, churn)
	}
}

// Requests inside an h2c tunnel would reach the upstream uninspected, so the
// upgrade is dropped and the request answered as usual. WebSocket upgrades
// still pass.
func TestH2CUpgradeIsNotForwarded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "upgrade=%q", r.Header.Get("Upgrade"))
	}))
	defer up.Close()
	front := httptest.NewServer(newTestEngine(Settings{}).Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL})))
	defer front.Close()
	for proto, want := range map[string]string{"h2c": `""`, "H2C, websocket": `""`, "HTTP/2.0": `""`, "websocket": `"websocket"`} {
		code, body := rawRequest(t, front.Listener.Addr().String(),
			"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nUpgrade: "+proto+"\r\n\r\n")
		if code != http.StatusOK || !strings.Contains(body, "upgrade="+want) {
			t.Errorf("%s: %d %s, want upgrade=%s", proto, code, body, want)
		}
	}
}

// One tarpitted client keeps Shutdown waiting for the whole drain timeout.
func TestTarpitDoesNotHoldShutdown(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app") }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Tarpit.DripInterval = config.Duration(100 * time.Millisecond)
	cfg.Tarpit.MaxDuration = config.Duration(10 * time.Minute) // the default
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	base := "http://" + srv.Addrs()[0].String()
	getAs(t, base, "/.env", "203.0.113.70", nil)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, base+"/", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.70")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()
	waitFor(t, func() bool { return srv.Deception().Svc.Tarpit.Stats().Active == 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	if err := srv.Stop(ctx); err != nil {
		t.Fatalf("one tarpitted client blocked shutdown for %s: %v", time.Since(start).Round(time.Millisecond), err)
	}
}

// docs/proxy.md: inbound Forwarded and X-Forwarded-* headers are removed
// unless the peer is trusted.
func TestForwardedHeadersFromUntrustedPeer(t *testing.T) {
	var mu sync.Mutex
	var seen http.Header
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = r.Header.Clone()
		mu.Unlock()
	}))
	defer up.Close()
	rt := mustRouter(t, RouterOptions{DefaultUpstream: up.URL})
	req := httptest.NewRequest(http.MethodGet, "http://app.test/x", nil)
	req.RemoteAddr = "192.0.2.10:4000"
	for _, h := range []string{"X-Forwarded-Port", "X-Forwarded-Prefix", "X-Forwarded-Server", "X-Forwarded-Ssl", "X-Forwarded-User"} {
		req.Header.Set(h, "spoofed")
	}
	rt.ServeHTTP(httptest.NewRecorder(), req)
	mu.Lock()
	defer mu.Unlock()
	for h, v := range seen {
		if strings.HasPrefix(h, "X-Forwarded-") && v[0] == "spoofed" {
			t.Errorf("untrusted %s reached the upstream", h)
		}
	}
}

// The upstream transport adds its own Accept-Encoding and decompresses the
// answer, so responses to clients that did not ask for gzip are rewritten.
func TestResponsesPassThroughCompressed(t *testing.T) {
	var sawAE atomic.Value
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(bytes.Repeat([]byte("a"), 4096))
	_ = zw.Close()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAE.Store(r.Header.Get("Accept-Encoding"))
		// A pre-compressed object, as object stores and static servers send.
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Etag", `"v1"`)
		w.Header().Set("Content-Length", fmt.Sprint(gz.Len()))
		_, _ = w.Write(gz.Bytes())
	}))
	defer up.Close()
	front := httptest.NewServer(newTestEngine(Settings{}).Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL})))
	defer front.Close()
	get := func(base string) (string, int64) {
		c := &http.Client{Transport: &http.Transport{DisableCompression: true}}
		resp, err := c.Get(base + "/x.gz")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.Header.Get("Content-Encoding"), resp.ContentLength
	}
	de, dl := get(up.URL)
	direct := sawAE.Load()
	pe, pl := get(front.URL)
	if de != pe || dl != pl || direct != sawAE.Load() {
		t.Fatalf("direct: encoding %q length %d, upstream saw Accept-Encoding %q; proxied: encoding %q length %d, Accept-Encoding %q", de, dl, direct, pe, pl, sawAE.Load())
	}
}

// Turning deception on by reload must probe the upstream, whatever happened
// while it was off, or every decoy stays disabled.
func TestEnablingDeceptionByReloadProbes(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.Enabled = false
	srv, _ := startServer(t, cfg)
	cfg.Upstream.URL = other.URL
	srv.Deception().Apply(&cfg) // still off, and the upstream changes
	cfg.Deception.Enabled = true
	srv.Deception().Apply(&cfg)
	waitFor(t, func() bool {
		return srv.Deception().Svc.Match(httptest.NewRequest(http.MethodGet, "/.env", nil)) != nil
	})
}

// When the gate falls back to a weaker action, the log must not pair the
// stronger one with "enforced".
func TestDecisionLogDoesNotClaimAShadowBlockWasEnforced(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("real app")) }))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	srv, _ := startServer(t, cfg)
	logBuf := &syncBuf{}
	cfg.Observability.DecisionsLog = config.DecisionsLog{Enabled: true, Format: "json", File: "stderr", Buffer: 100}
	obs, err := NewObservabilityService(&cfg, srv, ObservabilityOptions{DecisionLogStderr: logBuf}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	srv.engine.SetStages([]Stage{
		StageFunc{N: "stored", F: func(context.Context, *RequestContext) (Action, error) {
			return Action{Kind: ActionBlock, Reason: "stored", Scenario: "acme/new-rule", Shadow: true}, nil
		}},
		StageFunc{N: "scoring", F: func(context.Context, *RequestContext) (Action, error) {
			return Action{Kind: ActionChallenge, Reason: "behaviour_score", Scenario: "bindii/behaviour-score"}, nil
		}},
	})
	code, _ := getAs(t, "http://"+srv.Addrs()[0].String(), "/x", "203.0.113.77", nil)
	for i := 0; i < 100 && !strings.Contains(logBuf.String(), "acme/new-rule"); i++ {
		time.Sleep(10 * time.Millisecond) // observers may run after the client has its response
	}
	_ = obs.Close(context.Background())
	found := false
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil || !strings.Contains(line, "acme/new-rule") {
			continue
		}
		found = true
		if rec["action"] == "block" && rec["outcome"] == OutcomeEnforced {
			t.Errorf("response was %v, a challenge or the app, but the log says the shadow scenario's block was enforced: %s", code, line)
		}
	}
	if !found {
		t.Errorf("setup: no record names the shadow scenario: %s", logBuf.String())
	}
}

// A long parameter must not crowd out what changes in another.
func TestFillerParameterDoesNotHideMutations(t *testing.T) {
	event := func(payload, filler string) *scoring.Event {
		target := "/api/search?q=" + strings.Repeat("a", 130) + "%27" + payload + "&z=" + filler
		rc := &RequestContext{Request: httptest.NewRequest(http.MethodGet, target, nil), Annotations: map[string]any{}}
		return buildEvent(rc, func(*RequestContext) string { return "" }, func(identity.Client) bool { return false })
	}
	for name, filler := range map[string]string{"short query (control)": "A", "8 KB filler": strings.Repeat("A", 8<<10)} {
		a, b := event("UNION,SELECT,password,FROM,users", filler), event("OR,SLEEP(5),AND,benchmark(1,2)", filler)
		if !scoring.SignaturesDiffer(a.PayloadSig, b.PayloadSig) || a.PayloadHash == b.PayloadHash {
			t.Errorf("%s: two different payloads have the same fingerprint", name)
		}
	}
}

// A handler that panics after taking over the connection did not answer
// with a server error.
func TestPanicAfterHijackIsNotRecordedAs500(t *testing.T) {
	e := newTestEngine(Settings{})
	got := make(chan int, 1)
	e.AddObserver(ObserverFunc(func(rc *RequestContext) { got <- rc.Response.Status }))
	s := httptest.NewServer(e.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n"))
		_ = c.Close()
		panic(http.ErrAbortHandler)
	})))
	defer s.Close()
	if resp, err := http.Get(s.URL); err == nil {
		_ = resp.Body.Close()
	}
	select {
	case st := <-got:
		if st != http.StatusSwitchingProtocols {
			t.Errorf("recorded status %d, want 101", st)
		}
	case <-time.After(time.Second): // not observed at all before the change
	}
}
