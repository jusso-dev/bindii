package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url+"/events", nil)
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
				alive[ip+" events"] = openEvents(t, http.DefaultClient, "http://"+addr, ip)
				alive[ip+" events over HTTP/2"] = openEvents(t, h2, "http://"+addr, ip)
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

func TestIsStream(t *testing.T) {
	for ct, want := range map[string]bool{
		"text/event-stream": true, "Text/Event-Stream; charset=utf-8": true, "application/x-ndjson": true, "application/grpc+proto": true, "multipart/x-mixed-replace; boundary=b": true,
		"": false, "text/html": false, "application/json": false, "multipart/byteranges": false, "video/mp4": false,
	} {
		if got := isStream(ct); got != want {
			t.Errorf("%q: %t", ct, got)
		}
	}
}
