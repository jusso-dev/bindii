package proxy

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
)

func quietLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func newTestEngine(s Settings) *Engine {
	if s.Budget == 0 {
		s.Budget = time.Second
	}
	if s.ErrorThreshold == 0 {
		s.ErrorThreshold = 3
		s.Window = time.Minute
		s.Cooldown = time.Minute
	}
	if s.MaxBodyInspect == 0 {
		s.MaxBodyInspect = 64 << 10
	}
	return NewEngine(s, quietLog())
}

func echoUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Seen-Path", r.URL.Path)
		w.Header().Set("X-Seen-Host", r.Host)
		w.Header().Set("X-Seen-XFF", r.Header.Get("X-Forwarded-For"))
		w.Header().Set("X-Seen-Proto", r.Header.Get("X-Forwarded-Proto"))
		w.Header().Set("X-Seen-Fwd", r.Header.Get("Forwarded"))
		w.Header().Set("X-Seen-Conn", r.Header.Get("Connection")+"|"+r.Header.Get("Keep-Alive")+"|"+r.Header.Get("X-Hop"))
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func mustRouter(t *testing.T, o RouterOptions) *Router {
	t.Helper()
	if o.ResponseHeaderTimeout == 0 {
		o.ResponseHeaderTimeout = 5 * time.Second
	}
	if o.IdleConnTimeout == 0 {
		o.IdleConnTimeout = time.Minute
	}
	o.Log = cmp.Or(o.Log, quietLog())
	r, err := NewRouter(o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRoutingByHostAndPath(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "a") }))
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "b") }))
	c := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "c") }))
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "d") }))
	defer a.Close()
	defer b.Close()
	defer c.Close()
	defer d.Close()
	rt := mustRouter(t, RouterOptions{Routes: []config.Route{
		{Host: "*", PathPrefix: "/static/", Upstream: b.URL},
		{Host: "api.example.com", PathPrefix: "/", Upstream: a.URL},
		{Host: "*.example.com", PathPrefix: "/", Upstream: c.URL},
		{Host: "api.example.com", PathPrefix: "/v2/", Upstream: d.URL},
		{Host: "dot.example.org.", PathPrefix: "/", Upstream: d.URL},
	}})
	cases := []struct{ host, path, want string }{
		{"api.example.com", "/users", "a"},
		{"API.example.com:8080", "/users", "a"},
		{"api.example.com", "/v2/x", "d"},
		{"api.example.com", "/static/app.js", "a"}, // exact host beats any-host
		{"other.org", "/static/app.js", "b"},
		{"www.example.com", "/", "c"},
		{"example.com", "/", ""}, // wildcard needs a subdomain
		// A full stop at the end is part of a complete name, and of no other.
		{"api.example.com.", "/users", "a"},
		{"api.example.com.:8443", "/v2/x", "d"},
		{"www.example.com.", "/", "c"},
		{"example.com.", "/", ""},
		{"dot.example.org", "/", "d"},
		{"dot.example.org.", "/", "d"},
		{"api.example.com..", "/users", ""}, // no name
		{"other.org", "/", ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+tc.path, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		if tc.want == "" {
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s%s: code %d", tc.host, tc.path, rec.Code)
			}
			continue
		}
		if rec.Body.String() != tc.want {
			t.Errorf("%s%s: got %q want %q", tc.host, tc.path, rec.Body.String(), tc.want)
		}
	}
}

func TestForwardingHeadersTrust(t *testing.T) {
	up := echoUpstream(t)
	trusted, _ := ParseTrusted([]string{"10.0.0.0/8"})
	rt := mustRouter(t, RouterOptions{DefaultUpstream: up.URL, TrustedProxies: trusted})

	do := func(remote string, hdr map[string]string) http.Header {
		req := httptest.NewRequest(http.MethodGet, "http://app.test/x", nil)
		req.RemoteAddr = remote
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		return rec.Header()
	}
	spoof := map[string]string{"X-Forwarded-For": "6.6.6.6", "Forwarded": "for=6.6.6.6", "X-Forwarded-Proto": "https"}

	h := do("192.0.2.10:4000", spoof)
	if h.Get("X-Seen-XFF") != "192.0.2.10" || h.Get("X-Seen-Fwd") != "" || h.Get("X-Seen-Proto") != "http" {
		t.Fatalf("untrusted peer headers kept: xff=%q fwd=%q proto=%q", h.Get("X-Seen-XFF"), h.Get("X-Seen-Fwd"), h.Get("X-Seen-Proto"))
	}
	h = do("10.1.1.1:4000", spoof)
	if h.Get("X-Seen-XFF") != "6.6.6.6, 10.1.1.1" || h.Get("X-Seen-Fwd") != "for=6.6.6.6" || h.Get("X-Seen-Proto") != "https" {
		t.Fatalf("trusted peer chain lost: xff=%q fwd=%q proto=%q", h.Get("X-Seen-XFF"), h.Get("X-Seen-Fwd"), h.Get("X-Seen-Proto"))
	}
}

func TestHopByHopHeadersNotForwarded(t *testing.T) {
	up := echoUpstream(t)
	rt := mustRouter(t, RouterOptions{DefaultUpstream: up.URL})
	req := httptest.NewRequest(http.MethodGet, "http://app.test/", nil)
	req.Header.Set("Connection", "keep-alive, X-Hop")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("X-Hop", "secret")
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, req)
	if got := rec.Header().Get("X-Seen-Conn"); got != "||" {
		t.Fatalf("hop-by-hop headers forwarded: %q", got)
	}
}

func TestPreserveHost(t *testing.T) {
	up := echoUpstream(t)
	rt := mustRouter(t, RouterOptions{Routes: []config.Route{{Host: "*", PathPrefix: "/", Upstream: up.URL, PreserveHost: true}}})
	req := httptest.NewRequest(http.MethodGet, "http://public.example/", nil)
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, req)
	if rec.Header().Get("X-Seen-Host") != "public.example" {
		t.Fatalf("host = %q", rec.Header().Get("X-Seen-Host"))
	}
}

func TestBodyInspectedAndReplayed(t *testing.T) {
	up := echoUpstream(t)
	e := newTestEngine(Settings{MaxBodyInspect: 16})
	var seen []byte
	e.SetStages([]Stage{StageFunc{N: "body", F: func(_ context.Context, rc *RequestContext) (Action, error) {
		b, err := rc.InspectBody()
		seen = append([]byte(nil), b...)
		return Action{}, err
	}}})
	h := e.Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL}))
	srv := httptest.NewServer(h)
	defer srv.Close()

	payload := strings.Repeat("0123456789", 100)
	resp, err := http.Post(srv.URL, "text/plain", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(got) != payload {
		t.Fatalf("upstream body altered: %d bytes", len(got))
	}
	if string(seen) != payload[:16] {
		t.Fatalf("inspected prefix %q", seen)
	}

	// Chunked body with unknown length.
	pr, pw := io.Pipe()
	go func() { _, _ = io.WriteString(pw, payload); _ = pw.Close() }()
	resp, err = http.Post(srv.URL, "text/plain", pr)
	if err != nil {
		t.Fatal(err)
	}
	got, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(got) != payload {
		t.Fatal("chunked body altered")
	}
}

func TestStreamingNotBuffered(t *testing.T) {
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: second\n\n")
	}))
	defer up.Close()
	defer close(release)
	e := newTestEngine(Settings{})
	srv := httptest.NewServer(e.Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL})))
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	line := make(chan string, 1)
	go func() {
		l, _ := bufio.NewReader(resp.Body).ReadString('\n')
		line <- l
	}()
	select {
	case l := <-line:
		if l != "data: first\n" {
			t.Fatalf("got %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first event buffered")
	}
}

func TestWebSocketPassthrough(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "upgrade required", http.StatusUpgradeRequired)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		// Echo raw bytes; framing is irrelevant to passthrough.
		_, _ = io.Copy(conn, brw)
	}))
	defer up.Close()

	var status atomic.Int64
	e := newTestEngine(Settings{})
	e.AddObserver(ObserverFunc(func(rc *RequestContext) { status.Store(int64(rc.Response.Status)) }))
	srv := httptest.NewServer(e.Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL})))
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_, _ = io.WriteString(conn, "ping-frame")
	buf := make([]byte, 10)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping-frame" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	_ = conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for status.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if status.Load() != http.StatusSwitchingProtocols {
		t.Fatalf("observed status %d", status.Load())
	}
}

func TestHTTP2Passthrough(t *testing.T) {
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "proto=%s", r.Proto)
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	defer up.Close()

	o := RouterOptions{DefaultUpstream: up.URL, ResponseHeaderTimeout: 5 * time.Second, IdleConnTimeout: time.Minute, Log: quietLog()}
	rt, err := NewRouter(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range rt.transports {
		tr.TLSClientConfig = up.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	}
	e := newTestEngine(Settings{})
	front := httptest.NewUnstartedServer(e.Handler(rt))
	front.EnableHTTP2 = true
	front.StartTLS()
	defer front.Close()

	resp, err := front.Client().Get(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 || string(body) != "proto=HTTP/2.0" {
		t.Fatalf("client proto %s, upstream saw %q", resp.Proto, body)
	}
}

func TestH2CUpstream(t *testing.T) {
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "proto=%s", r.Proto)
	}))
	up.Config.Protocols = &p
	up.Start()
	defer up.Close()
	rt := mustRouter(t, RouterOptions{Routes: []config.Route{{Host: "*", PathPrefix: "/", Upstream: up.URL, H2C: true}}})
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://x/", nil))
	if rec.Body.String() != "proto=HTTP/2.0" {
		t.Fatalf("got %q", rec.Body.String())
	}
}

func TestUpstreamErrorsAreGeneric(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	var upErrs atomic.Int64
	rt := mustRouter(t, RouterOptions{DefaultUpstream: "http://" + addr, ErrorObserver: func(*http.Request, error) { upErrs.Add(1) }})
	e := newTestEngine(Settings{ErrorThreshold: 1, Window: time.Minute, Cooldown: time.Minute})
	h := e.Handler(rt)
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://x/", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("code %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), addr) || strings.Contains(rec.Body.String(), "refused") {
			t.Fatalf("upstream detail leaked: %q", rec.Body.String())
		}
	}
	if upErrs.Load() != 3 {
		t.Fatalf("upstream errors %d", upErrs.Load())
	}
	if e.Stats().CircuitOpen || e.Stats().InspectionErrors != 0 {
		t.Fatal("upstream errors tripped the breaker")
	}
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
}

func serve(h http.Handler) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://x/", nil))
	return rec
}

func TestStagePanicRecoveredBothModes(t *testing.T) {
	for _, closed := range []bool{false, true} {
		e := newTestEngine(Settings{FailClosed: closed})
		ran := false
		e.SetStages([]Stage{
			StageFunc{N: "boom", F: func(context.Context, *RequestContext) (Action, error) { panic("kaboom") }},
			StageFunc{N: "after", F: func(context.Context, *RequestContext) (Action, error) { ran = true; return Action{}, nil }},
		})
		rec := serve(e.Handler(okHandler()))
		want := http.StatusOK
		if closed {
			want = http.StatusServiceUnavailable
		}
		if rec.Code != want {
			t.Fatalf("closed=%v code %d", closed, rec.Code)
		}
		if ran {
			t.Fatal("stages after a panic ran")
		}
		if e.Stats().Panics != 1 || e.Stats().InspectionErrors != 1 {
			t.Fatalf("stats %+v", e.Stats())
		}
	}
}

func TestBudgetExceededBothModes(t *testing.T) {
	for _, closed := range []bool{false, true} {
		e := newTestEngine(Settings{Budget: 5 * time.Millisecond, FailClosed: closed})
		e.SetStages([]Stage{
			StageFunc{N: "slow", F: func(ctx context.Context, _ *RequestContext) (Action, error) {
				select {
				case <-time.After(30 * time.Millisecond):
				case <-ctx.Done():
				}
				return Action{Kind: ActionBlock}, ctx.Err() // gave up: no result
			}},
			StageFunc{N: "never", F: func(context.Context, *RequestContext) (Action, error) {
				t.Error("stage after budget ran")
				return Action{}, nil
			}},
		})
		rec := serve(e.Handler(okHandler()))
		want := http.StatusOK
		if closed {
			want = http.StatusServiceUnavailable
		}
		if rec.Code != want {
			t.Fatalf("closed=%v code %d", closed, rec.Code)
		}
		if e.Stats().BudgetExceeded != 1 {
			t.Fatalf("budget counter %d", e.Stats().BudgetExceeded)
		}
	}
}

// The action of a completed stage stands whatever happens to a later one.
// Otherwise a blocked client that makes inspection slow (with padded
// requests) or makes a stage fail would be let through.
func TestCompletedActionSurvivesLaterStageFailure(t *testing.T) {
	later := map[string]func(ctx context.Context) (Action, error){
		"overrun":        func(ctx context.Context) (Action, error) { <-ctx.Done(); return Action{}, nil },
		"weaker overrun": func(ctx context.Context) (Action, error) { <-ctx.Done(); return Action{Kind: ActionLog}, nil },
		"gave up":        func(ctx context.Context) (Action, error) { <-ctx.Done(); return Action{}, ctx.Err() },
		"internal error": func(context.Context) (Action, error) { return Action{}, errors.New("broken") },
		"panic":          func(context.Context) (Action, error) { panic("boom") },
	}
	for name, f := range later {
		t.Run(name, func(t *testing.T) {
			e := newTestEngine(Settings{Budget: 20 * time.Millisecond})
			e.SetStages([]Stage{
				StageFunc{N: "decisions", F: func(context.Context, *RequestContext) (Action, error) {
					return Action{Kind: ActionBlock, Reason: "stored"}, nil
				}},
				StageFunc{N: "later", F: func(ctx context.Context, _ *RequestContext) (Action, error) { return f(ctx) }},
			})
			served := false
			rec := serve(e.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true })))
			if rec.Code != http.StatusForbidden || served {
				t.Fatalf("blocked client got %d, reached the app: %v", rec.Code, served)
			}
		})
	}
}

// A stage that completes after the deadline has already cost its time, so
// its result counts; the stages after it are skipped.
func TestLateResultCountsAndSkipsTheRest(t *testing.T) {
	for _, closed := range []bool{false, true} {
		e := newTestEngine(Settings{Budget: 5 * time.Millisecond, FailClosed: closed})
		e.SetStages([]Stage{
			StageFunc{N: "late", F: func(ctx context.Context, _ *RequestContext) (Action, error) {
				<-ctx.Done()
				return Action{Kind: ActionBlock}, nil
			}},
			StageFunc{N: "never", F: func(context.Context, *RequestContext) (Action, error) {
				t.Error("stage after budget ran")
				return Action{}, nil
			}},
		})
		want := http.StatusForbidden
		if closed {
			want = http.StatusServiceUnavailable
		}
		if rec := serve(e.Handler(okHandler())); rec.Code != want || e.Stats().BudgetExceeded != 1 {
			t.Fatalf("closed=%v: code %d, budget counter %d", closed, rec.Code, e.Stats().BudgetExceeded)
		}
	}
}

func TestDecoySurvivesLaterOverrun(t *testing.T) {
	e := newTestEngine(Settings{Budget: 5 * time.Millisecond})
	e.SetDecoyResponder(func(w http.ResponseWriter, _ *http.Request, _ *RequestContext, _ bool, _ http.Handler) {
		w.WriteHeader(http.StatusTeapot)
	})
	e.SetStages([]Stage{
		StageFunc{N: "deception", F: func(context.Context, *RequestContext) (Action, error) { return Action{Kind: ActionDecoy}, nil }},
		StageFunc{N: "slow", F: func(ctx context.Context, _ *RequestContext) (Action, error) { <-ctx.Done(); return Action{}, nil }},
	})
	if rec := serve(e.Handler(okHandler())); rec.Code != http.StatusTeapot {
		t.Fatalf("decoy not served: %d", rec.Code)
	}
}

func TestBreakerOpensAndRecovers(t *testing.T) {
	for _, closed := range []bool{false, true} {
		e := newTestEngine(Settings{ErrorThreshold: 3, Window: time.Minute, Cooldown: time.Minute, FailClosed: closed})
		now := time.Unix(1000, 0)
		e.now = func() time.Time { return now }
		var calls atomic.Int64
		fail := atomic.Bool{}
		fail.Store(true)
		e.SetStages([]Stage{StageFunc{N: "flaky", F: func(context.Context, *RequestContext) (Action, error) {
			calls.Add(1)
			if fail.Load() {
				return Action{}, errors.New("internal")
			}
			return Action{}, nil
		}}})
		h := e.Handler(okHandler())
		for i := 0; i < 3; i++ {
			serve(h)
			now = now.Add(time.Second)
		}
		if !e.Stats().CircuitOpen || e.Stats().BreakerTrips != 1 {
			t.Fatalf("breaker not open: %+v", e.Stats())
		}
		before := calls.Load()
		rec := serve(h)
		if calls.Load() != before {
			t.Fatal("inspection ran while breaker open")
		}
		want := http.StatusOK
		if closed {
			want = http.StatusServiceUnavailable
		}
		if rec.Code != want {
			t.Fatalf("closed=%v breaker-open code %d", closed, rec.Code)
		}
		fail.Store(false)
		now = now.Add(61 * time.Second)
		rec = serve(h)
		if rec.Code != http.StatusOK || calls.Load() == before || e.Stats().CircuitOpen {
			t.Fatalf("no recovery after cooldown: code %d", rec.Code)
		}
	}
}

func TestBreakerWindow(t *testing.T) {
	b := newBreaker(3, 10*time.Second, time.Minute)
	t0 := time.Unix(0, 0)
	b.record(t0)
	b.record(t0.Add(6 * time.Second))
	if b.record(t0.Add(12 * time.Second)) {
		t.Fatal("errors spread wider than the window opened the breaker")
	}
	if !b.record(t0.Add(13 * time.Second)) {
		t.Fatal("three errors within the window did not open the breaker")
	}
}

func TestEnforceAndShadow(t *testing.T) {
	block := StageFunc{N: "b", F: func(context.Context, *RequestContext) (Action, error) {
		return Action{Kind: ActionBlock, Reason: "test"}, nil
	}}
	e := newTestEngine(Settings{})
	e.SetStages([]Stage{block})
	var applied Action
	e.AddObserver(ObserverFunc(func(rc *RequestContext) { applied = rc.Applied }))
	rec := serve(e.Handler(okHandler()))
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "test") {
		t.Fatalf("enforce: %d %q", rec.Code, rec.Body.String())
	}
	if applied.Kind != ActionBlock {
		t.Fatalf("applied %v", applied.Kind)
	}

	e.Apply(Settings{Budget: time.Second, Shadow: true, ErrorThreshold: 3, Window: time.Minute, Cooldown: time.Minute, MaxBodyInspect: 1})
	rec = serve(e.Handler(okHandler()))
	if rec.Code != http.StatusOK || !applied.Shadow || applied.Kind != ActionLog {
		t.Fatalf("shadow: %d %+v", rec.Code, applied)
	}
}

func TestObserverSeesResponseAndPanicsContained(t *testing.T) {
	e := newTestEngine(Settings{})
	var meta ResponseMeta
	var id string
	e.AddObserver(ObserverFunc(func(*RequestContext) { panic("observer") }))
	e.AddObserver(ObserverFunc(func(rc *RequestContext) { meta = *rc.Response; id = rc.RequestID }))
	h := e.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, "12345")
	}))
	serve(h)
	if meta.Status != http.StatusTeapot || meta.Bytes != 5 || id == "" {
		t.Fatalf("meta %+v id %q", meta, id)
	}
}

func TestRequestContextAvailableToHandler(t *testing.T) {
	e := newTestEngine(Settings{})
	h := e.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc, ok := FromContext(r.Context())
		if !ok || rc.RequestID == "" || !rc.Client.IP.IsValid() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	if serve(h).Code != http.StatusOK {
		t.Fatal("request context missing")
	}
}

func TestWriterInterfaces(t *testing.T) {
	e := newTestEngine(Settings{})
	h := e.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Error("no Flusher")
		}
		if _, ok := w.(http.Hijacker); !ok {
			t.Error("no Hijacker")
		}
		if _, ok := w.(io.ReaderFrom); !ok {
			t.Error("no ReaderFrom")
		}
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("controller flush: %v", err)
		}
		n, err := w.(io.ReaderFrom).ReadFrom(strings.NewReader("abc"))
		if n != 3 || err != nil {
			t.Errorf("ReadFrom %d %v", n, err)
		}
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != "abc" {
		t.Fatalf("body %q", b)
	}
}

func TestActionKindNames(t *testing.T) {
	for _, n := range []string{"allow", "log", "challenge", "tarpit", "block"} {
		k, ok := ParseActionKind(n)
		if !ok || k.String() != n {
			t.Fatalf("%s", n)
		}
	}
	if _, ok := ParseActionKind("nope"); ok || ActionKind(99).String() != "unknown" {
		t.Fatal("unknown")
	}
}

func TestRedirectHTTPS(t *testing.T) {
	rec := httptest.NewRecorder()
	RedirectHTTPS("8443").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/a?b=1", nil))
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "https://example.com:8443/a?b=1" {
		t.Fatalf("%d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// writeCert writes a self-signed certificate for 127.0.0.1 with the given
// common name.
func writeCert(t *testing.T, dir, name, cn string) config.Certificate {
	t.Helper()
	certPEM, keyPEM := selfSigned(t, cn)
	c := config.Certificate{CertFile: filepath.Join(dir, name+".crt"), KeyFile: filepath.Join(dir, name+".key")}
	if err := os.WriteFile(c.CertFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.KeyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestServerTLSReloadAndRoutes(t *testing.T) {
	up1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "one") }))
	up2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "two") }))
	defer up1.Close()
	defer up2.Close()
	dir := t.TempDir()
	certA := writeCert(t, dir, "a", "cert-a")
	certB := writeCert(t, dir, "b", "cert-b")

	cfg := testDefaults()
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Upstream.URL = up1.URL
	cfg.TLS.Enabled = true
	cfg.TLS.Listen = "127.0.0.1:0"
	cfg.TLS.Certificates = []config.Certificate{certA}
	prov := newTestProvider(t, cfg)

	srv, err := NewServer(prov, NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()
	addrs := srv.Addrs()
	plainAddr, tlsAddr := addrs[0].String(), addrs[1].String()

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- test certificates
		ForceAttemptHTTP2: true,
	}}
	get := func(url string) (string, *http.Response) {
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(b), resp
	}
	body, resp := get("https://" + tlsAddr + "/")
	if body != "one" || resp.TLS.PeerCertificates[0].Subject.CommonName != "cert-a" || resp.ProtoMajor != 2 {
		t.Fatalf("initial: %q %s %s", body, resp.TLS.PeerCertificates[0].Subject.CommonName, resp.Proto)
	}
	if body, _ := get("http://" + plainAddr + "/"); body != "one" {
		t.Fatalf("plain: %q", body)
	}

	// Hold a connection open across the reload to prove it is not dropped.
	held, err := tls.Dial("tcp", tlsAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) // #nosec G402 -- test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()

	cfg2 := cfg
	cfg2.Upstream.URL = up2.URL
	cfg2.TLS.Certificates = []config.Certificate{certB}
	prov.set(t, cfg2)
	waitFor(t, func() bool { b, _ := get("http://" + plainAddr + "/"); return b == "two" })

	// A fresh client avoids TLS session resumption, which keeps the
	// certificate chain of the original session.
	client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- test
	body, resp = get("https://" + tlsAddr + "/")
	if body != "two" || resp.TLS.PeerCertificates[0].Subject.CommonName != "cert-b" {
		t.Fatalf("after reload: %q %s", body, resp.TLS.PeerCertificates[0].Subject.CommonName)
	}

	_ = held.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(held, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	r, err := http.ReadResponse(bufio.NewReader(held), nil)
	if err != nil {
		t.Fatalf("held connection dropped by reload: %v", err)
	}
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if string(b) != "two" {
		t.Fatalf("held connection got %q", b)
	}
}

func TestServerInvalidCertKeepsOld(t *testing.T) {
	dir := t.TempDir()
	certA := writeCert(t, dir, "a", "cert-a")
	m, err := NewTLSManager(config.TLS{Certificates: []config.Certificate{certA}, MinVersion: "1.2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(config.TLS{Certificates: []config.Certificate{{CertFile: "/nope", KeyFile: "/nope"}}, MinVersion: "1.2"}); err == nil {
		t.Fatal("bad certificate accepted")
	}
	c, err := m.getCertificate(&tls.ClientHelloInfo{})
	if err != nil || c.Leaf.Subject.CommonName != "cert-a" {
		t.Fatal("old certificate lost")
	}
}

func TestServerH2CListener(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) }))
	defer up.Close()
	cfg := testDefaults()
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Upstream.URL = up.URL
	cfg.Proxy.H2C = true
	prov := newTestProvider(t, cfg)
	srv, err := NewServer(prov, NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: &http.Transport{Protocols: &p}}
	resp, err := client.Get("http://" + srv.Addrs()[0].String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("client spoke %s", resp.Proto)
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestServerDrainsInFlight(t *testing.T) {
	started := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		time.Sleep(200 * time.Millisecond)
		_, _ = io.WriteString(w, "done")
	}))
	defer up.Close()
	cfg := testDefaults()
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Upstream.URL = up.URL
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	result := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + srv.Addrs()[0].String() + "/")
		if err != nil {
			result <- err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		result <- string(b)
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-result; got != "done" {
		t.Fatalf("in-flight request: %q", got)
	}
}

// testProvider is a config.Provider whose snapshot can be replaced.
type testProvider struct {
	cur  atomic.Pointer[config.Snapshot]
	subs chan *config.Snapshot
}

func newTestProvider(t *testing.T, c config.Config) *testProvider {
	t.Helper()
	s, err := config.FromConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	p := &testProvider{subs: make(chan *config.Snapshot, 1)}
	p.cur.Store(s)
	return p
}

func (p *testProvider) Current() *config.Snapshot { return p.cur.Load() }

func (p *testProvider) Subscribe() (<-chan *config.Snapshot, func()) { return p.subs, func() {} }

func (p *testProvider) set(t *testing.T, c config.Config) {
	t.Helper()
	s, err := config.FromConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	p.cur.Store(s)
	p.subs <- s
}

// TestWebSocketOutlivesReadTimeout proves hijacked connections are not cut
// off by the server's ReadTimeout.
func TestWebSocketOutlivesReadTimeout(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw)
	}))
	defer up.Close()
	e := newTestEngine(Settings{})
	front := httptest.NewUnstartedServer(e.Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL})))
	front.Config.ReadTimeout = 200 * time.Millisecond
	front.Config.ReadHeaderTimeout = 200 * time.Millisecond
	front.Start()
	defer front.Close()

	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v", err)
	}
	time.Sleep(600 * time.Millisecond) // three times the read timeout
	_, _ = io.WriteString(conn, "late")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "late" {
		t.Fatalf("connection cut by read timeout: %q %v", buf, err)
	}
}

// While the breaker is open nothing is inspected. If the clock is set back
// meanwhile, that must not last until it gets there again.
func TestBreakerClosesWhenTheClockIsSetBack(t *testing.T) {
	b := newBreaker(1, time.Minute, time.Minute)
	t0 := time.Unix(1_800_000_000, 0)
	if !b.record(t0) || !b.isOpen(t0) || !b.isOpen(t0.Add(59*time.Second)) || b.isOpen(t0.Add(time.Minute)) {
		t.Fatal("not open for its cooldown")
	}
	if just := t0.Add(-time.Millisecond); !b.isOpen(just) || b.record(just) {
		t.Fatal("an error of the same moment opened it twice")
	}
	back := t0.Add(-time.Hour)
	if b.isOpen(back) {
		t.Fatal("open for another hour after the clock was set back")
	}
	if !b.record(back) || !b.isOpen(back) {
		t.Fatal("does not open again after the clock was set back")
	}
}

func TestBreakerSkipsResolver(t *testing.T) {
	e := newTestEngine(Settings{ErrorThreshold: 1, Window: time.Minute, Cooldown: time.Minute})
	calls := 0
	e.SetResolver(func(r *http.Request) identity.Client { calls++; return identity.FromRemoteAddr(r.RemoteAddr) })
	e.SetStages([]Stage{StageFunc{N: "fail", F: func(context.Context, *RequestContext) (Action, error) {
		return Action{}, errors.New("internal")
	}}})
	h := e.Handler(okHandler())
	serve(h) // opens the breaker
	before := calls
	serve(h)
	if calls != before {
		t.Fatal("resolver ran while breaker open")
	}
}

// Some frameworks and servers take the path from a header field, if there is
// one. The application must not serve another path than the one that was
// inspected, whether the client is a visitor or a proxy that passes everything
// on. A login service that nginx asks (auth_request) needs the whole address.
func TestNoHeaderReplacesThePath(t *testing.T) {
	seen := make(chan http.Header, 1)
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen <- r.Header.Clone() }))
	defer up.Close()
	for trusted, nets := range map[bool][]netip.Prefix{false: nil, true: {netip.MustParsePrefix("127.0.0.0/8")}} {
		front := httptest.NewServer(NewEngine(Settings{Budget: time.Second}, quietLog()).Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL, TrustedProxies: nets})))
		for _, name := range []string{"X-Original-URL", "X-Rewrite-URL", "x-original-url"} {
			for value, stays := range map[string]bool{"/admin/users": false, "admin": false, "//app/admin": false, " /admin": false, "https://app.example/page?x=1": trusted} {
				req, _ := http.NewRequest(http.MethodGet, front.URL+"/status/", nil)
				req.Header[name] = []string{value}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if h := <-seen; (h.Get(name) != "") != stays {
					t.Errorf("trusted %t, %s: %q arrives as %q", trusted, name, value, h.Get(name))
				}
			}
		}
		front.Close()
	}
}

// PHP, WSGI and Rack know no difference between X_Forwarded_For and
// X-Forwarded-For, nor does PHP between that and X.Forwarded.For.
func TestUnderscoresForgeNoAddress(t *testing.T) {
	seen := make(chan http.Header, 1)
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen <- r.Header.Clone() }))
	defer up.Close()
	for trusted, nets := range map[bool][]netip.Prefix{false: nil, true: {netip.MustParsePrefix("127.0.0.0/8")}} {
		front := httptest.NewServer(mustRouter(t, RouterOptions{DefaultUpstream: up.URL, TrustedProxies: nets}))
		req, _ := http.NewRequest(http.MethodGet, front.URL+"/", nil)
		for _, name := range []string{"X_Forwarded_For", "x_forwarded-proto", "X-Forwarded_Host", "X_Real_IP", "X_Original_URL", "X_REWRITE_URL", "X.Forwarded.For", "x.original-url", "X~Real~IP"} {
			req.Header[name] = []string{"/6.6.6.6"}
		}
		req.Header["User_Name"] = []string{"sam"} // the application may want to have it
		req.Header["User.Group"] = []string{"tea"}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		h := <-seen
		for name, values := range h {
			if strings.Contains(strings.Join(values, " "), "6.6.6.6") {
				t.Errorf("trusted %t: %s arrives", trusted, name)
			}
		}
		if h.Get("User_name") != "sam" || h.Get("User.group") != "tea" {
			t.Errorf("trusted %t: another field is lost: %v", trusted, h)
		}
		front.Close()
	}
}
