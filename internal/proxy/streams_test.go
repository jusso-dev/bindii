package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
)

// streamingApp has a WebSocket that sends back what it gets, and an event stream.
func streamingApp(t *testing.T) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = brw.Flush()
			_, _ = io.Copy(conn, brw)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for {
			if _, err := io.WriteString(w, "data: tick\n\n"); err != nil || http.NewResponseController(w).Flush() != nil {
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}))
	t.Cleanup(up.Close)
	return up
}

// openWebSocket returns a function that reports whether the WebSocket still answers.
func openWebSocket(t *testing.T, addr, ip string) (alive func() bool) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Forwarded-For: "+ip+"\r\nUser-Agent: agent\r\n\r\n")
	br := bufio.NewReader(conn)
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%s: %v %v", ip, resp, err)
	}
	return func() bool {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, err := io.WriteString(conn, "tea")
		if err == nil {
			_, err = io.ReadFull(br, make([]byte, 3))
		}
		return err == nil
	}
}

// openEvents is openWebSocket for an event stream.
func openEvents(t *testing.T, c *http.Client, url, ip string) (alive func() bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", "agent")
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %v %v", ip, resp, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	lines := make(chan struct{})
	go func() {
		defer close(lines)
		for s := bufio.NewScanner(resp.Body); s.Scan(); {
			select {
			case lines <- struct{}{}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return func() bool {
		for range 4 { // what is still under way
			select {
			case _, ok := <-lines:
				if !ok {
					return false
				}
			case <-time.After(2 * time.Second):
				return false
			}
		}
		return true
	}
}

// Whoever is blocked must not go on with a connection that was opened before.
func TestOpenStreamsEndWithADecision(t *testing.T) {
	const own, other = "203.0.113.5", "203.0.113.6"
	for name, c := range map[string]struct {
		mode   string
		change func(*config.Config)
		decide decision.Decision
		ends   bool
	}{
		"blocked":                      {config.ModeEnforce, nil, decision.Decision{Action: "block", Origin: decision.OriginManual}, true},
		"tarpit of a scenario":         {config.ModeEnforce, nil, decision.Decision{Action: "tarpit", Origin: decision.OriginScenario}, true},
		"challenge":                    {config.ModeEnforce, nil, decision.Decision{Action: "challenge", Origin: decision.OriginScenario}, false},
		"only for the log":             {config.ModeEnforce, nil, decision.Decision{Action: "log", Origin: decision.OriginManual}, false},
		"shadow decision":              {config.ModeEnforce, nil, decision.Decision{Action: "block", Origin: decision.OriginScenario, Shadow: true}, false},
		"shadow mode":                  {config.ModeShadow, nil, decision.Decision{Action: "block", Origin: decision.OriginManual}, false},
		"shadow mode, enforced anyway": {config.ModeShadow, nil, decision.Decision{Action: "block", Origin: decision.OriginManual, EnforceInShadow: true}, true},
		"allowlisted":                  {config.ModeEnforce, func(c *config.Config) { c.Allowlist.CIDRs = []string{own} }, decision.Decision{Action: "block", Origin: decision.OriginManual}, false},
		"allowlisted path":             {config.ModeEnforce, func(c *config.Config) { c.Allowlist.Paths = []string{"/ws", "/events"} }, decision.Decision{Action: "block", Origin: decision.OriginManual}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := scoringConfig(t, streamingApp(t).URL, c.mode)
			cfg.Server.TrustedProxies, cfg.Proxy.H2C = []string{"127.0.0.1"}, true
			if c.change != nil {
				c.change(&cfg)
			}
			srv, _ := startServer(t, cfg)
			addr := srv.Addrs()[0].String()
			h2 := &http.Client{Transport: &http.Transport{Protocols: new(http.Protocols)}}
			h2.Transport.(*http.Transport).Protocols.SetUnencryptedHTTP2(true)
			t.Cleanup(h2.CloseIdleConnections)
			alive := map[string]func() bool{}
			for _, ip := range []string{own, other} {
				alive[ip+" WebSocket"] = openWebSocket(t, addr, ip)
				alive[ip+" events"] = openEvents(t, http.DefaultClient, "http://"+addr+"/events", ip)
				alive[ip+" events over HTTP/2"] = openEvents(t, h2, "http://"+addr+"/events", ip)
			}
			for what, f := range alive {
				if !f() {
					t.Fatalf("%s: not open", what)
				}
			}
			d := c.decide
			d.Scope, d.Value, d.ExpiresAt = decision.ScopeIP, own, time.Now().Add(time.Hour)
			if _, err := srv.Deception().DecisionStore().Add(t.Context(), d); err != nil {
				t.Fatal(err)
			}
			if c.ends {
				waitFor(t, func() bool {
					return !alive[own+" WebSocket"]() && !alive[own+" events"]() && !alive[own+" events over HTTP/2"]()
				})
			} else {
				time.Sleep(1500 * time.Millisecond) // longer than it takes to look
			}
			for what, f := range alive {
				if want := !c.ends || strings.HasPrefix(what, other); f() != want {
					t.Errorf("%s: open %t, want %t", what, !want, want)
				}
			}
			if n, want := srv.engine.streams.count(), map[bool]int{true: 3, false: 6}[c.ends]; n != want {
				t.Errorf("%d streams are remembered, want %d", n, want)
			}
		})
	}
}

// Nothing is remembered of a stream that has ended by itself.
func TestStreamsAreForgotten(t *testing.T) {
	srv, _ := startServer(t, scoringConfig(t, streamingApp(t).URL, config.ModeEnforce))
	addr := srv.Addrs()[0].String()
	for i := range 5 {
		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/events", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if waitFor(t, func() bool { return srv.engine.streams.count() == 1 }); i%2 == 0 {
			cancel()
		}
		_ = resp.Body.Close()
		cancel()
		waitFor(t, func() bool { return srv.engine.streams.count() == 0 })
	}
}

// Closing TLS waits for the client to read, and everybody else waits meanwhile.
func TestUnderTLS(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	if underTLS(tls.Server(a, &tls.Config{MinVersion: tls.VersionTLS13})) != a || underTLS(b) != b {
		t.Error("not the connection below")
	}
}

func TestIsStream(t *testing.T) {
	for ct, want := range map[string]bool{
		"text/event-stream": true, "Text/Event-Stream; charset=utf-8": true, "application/x-ndjson": true, "application/grpc+proto": true, "application/connect+json": true, "application/jsonl": true, "multipart/x-mixed-replace; boundary=b": true,
		"": false, "text/html": false, "application/json": false, "multipart/byteranges": false, "video/mp4": false,
	} {
		if got := isStream(ct); got != want {
			t.Errorf("%q: %t", ct, got)
		}
	}
}

// Streams go by the rules for a new request, as they are now, and not as they were
// when the stream was opened.
func TestStreamsGoByTheRulesOfNow(t *testing.T) {
	const ip = "203.0.113.5"
	block := decision.Decision{Scope: decision.ScopeIP, Value: ip, Action: "block", Origin: decision.OriginManual}
	for name, c := range map[string]struct {
		change func(*config.Config)
		before func(srv *Server)
		after  func(srv *Server, cfg config.Config)
		ends   bool
	}{
		"an address that is remembered for bouncers": {nil, func(srv *Server) { srv.gate.noteDynamic(netip.MustParseAddr(ip)) }, nil, true},
		"taken off the allowlist": {func(c *config.Config) { c.Allowlist.CIDRs = []string{ip} }, nil, func(srv *Server, cfg config.Config) {
			cfg.Allowlist.CIDRs = nil
			srv.gate.Reload(&cfg)
		}, true},
		"signed by an agent on the allowlist": {nil, func(srv *Server) {
			signed := func(rc *RequestContext) bool { return rc.Client.IP.String() == ip }
			srv.engine.streams.signed.Store(&signed)
		}, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := scoringConfig(t, streamingApp(t).URL, config.ModeEnforce)
			cfg.Server.TrustedProxies = []string{"127.0.0.1"}
			if c.change != nil {
				c.change(&cfg)
			}
			srv, _ := startServer(t, cfg)
			if c.before != nil {
				c.before(srv)
			}
			alive := openWebSocket(t, srv.Addrs()[0].String(), ip)
			d := block
			d.ExpiresAt = time.Now().Add(time.Hour)
			if _, err := srv.Deception().DecisionStore().Add(t.Context(), d); err != nil {
				t.Fatal(err)
			}
			if c.after != nil {
				if time.Sleep(1300 * time.Millisecond); !alive() {
					t.Fatal("ended before the change")
				}
				c.after(srv, cfg)
			}
			if c.ends {
				waitFor(t, func() bool { return !alive() })
			} else if time.Sleep(1300 * time.Millisecond); !alive() {
				t.Error("ended")
			}
		})
	}
}

// A decision on a fingerprint that has become common since holds nobody.
func TestStreamOfACommonFingerprint(t *testing.T) {
	cfg := scoringConfig(t, streamingApp(t).URL, config.ModeEnforce)
	cfg.Server.TrustedProxies, cfg.Identity.Correlation.CommonThreshold = []string{"127.0.0.1"}, 3
	srv, _ := startServer(t, cfg)
	addr := srv.Addrs()[0].String()
	first := openWebSocket(t, addr, "203.0.113.5")
	for i := range 6 {
		openWebSocket(t, addr, fmt.Sprintf("203.0.113.%d", 10+i))
	}
	key := srv.engine.streams.all()[0].rc.Client.CorrelationKey // of all of them
	d := decision.Decision{Scope: decision.ScopeCorrelation, Value: key, Action: "block", Origin: decision.OriginManual, ExpiresAt: time.Now().Add(time.Hour)}
	if _, err := srv.Deception().DecisionStore().Add(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	if time.Sleep(1300 * time.Millisecond); !first() {
		t.Error("the first visitor with a browser that everybody has is cut off")
	}
}

// An application that has Bindii built in may go on with a connection after its
// handler has returned, and may have writers around the one of the server.
func TestStreamsOfAnApplication(t *testing.T) {
	const held = "203.0.113.5"
	wrote := make(chan error, 100)
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = brw.Flush()
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, brw)
			}()
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if r.URL.Path == "/idle" {
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			wrote <- r.Context().Err()
			return
		}
		for {
			if _, err := io.WriteString(w, "data: tick\n\n"); err != nil {
				wrote <- err
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	})
	cfg := scoringConfig(t, "http://127.0.0.1:1", config.ModeEnforce)
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	srv, _ := startServer(t, cfg)
	for name, wrap := range map[string]func(http.Handler) http.Handler{
		"plain": func(h http.Handler) http.Handler { return h },
		"writer in between": func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(plainWriter{w, w.(http.Flusher)}, r) })
		},
	} {
		front := httptest.NewServer(wrap(srv.Engine().Handler(app)))
		t.Cleanup(front.Close)
		addr := strings.TrimPrefix(front.URL, "http://")
		paths := []string{"/events"}
		var ws func() bool
		if name == "plain" {
			paths = append(paths, "/idle")
			ws = openWebSocket(t, addr, held)
		}
		for _, path := range paths {
			openEvents(t, http.DefaultClient, "http://"+addr+path, held)
		}
		d, err := srv.Deception().DecisionStore().Add(t.Context(), decision.Decision{Scope: decision.ScopeIP, Value: held, Action: "block", Origin: decision.OriginManual, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		for range paths {
			select {
			case <-wrote:
			case <-time.After(4 * time.Second):
				t.Errorf("%s: a stream goes on", name)
			}
		}
		if ws != nil {
			waitFor(t, func() bool { return !ws() })
		}
		waitFor(t, func() bool { return srv.engine.streams.count() == 0 })
		if _, err := srv.Deception().DecisionStore().Delete(t.Context(), d.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// plainWriter has neither deadlines nor Unwrap.
type plainWriter struct {
	http.ResponseWriter
	http.Flusher
}
