package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
)

// An application may get a real page where a decoy is, long after the check
// at the start. The decoy must go, and whoever was held for it be let go,
// but not those who ran into another one.
func TestDecoyGivesWayToANewPage(t *testing.T) {
	var deployed, down atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case down.Load():
			w.WriteHeader(http.StatusBadGateway)
		case r.URL.Path == "/", deployed.Load() && r.URL.Path == "/mcp":
			_, _ = io.WriteString(w, "app "+r.URL.Path)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	cfg.Scoring.Enabled = false // the score of a hit fades within a minute
	srv, _ := startServer(t, cfg)
	d := srv.Deception()
	d.probeMu.Lock()
	d.recheckEvery = 50 * time.Millisecond
	d.probeMu.Unlock()
	base := "http://" + srv.Addrs()[0].String()
	waitFor(t, func() bool {
		d.probeMu.Lock()
		defer d.probeMu.Unlock()
		return len(d.clear) == len(d.decoyCfg)
	})
	held := func(ip string) bool {
		_, ok := d.Decisions().Lookup(clientFor(ip), "", time.Now(), decision.Skip{})
		return ok
	}
	getAs(t, base, "/mcp", "203.0.113.90", nil)
	getAs(t, base, "/.env", "203.0.113.91", nil)
	time.Sleep(300 * time.Millisecond) // checked again: still no page
	if !held("203.0.113.90") || !held("203.0.113.91") {
		t.Fatal("a client that hit a decoy is not held")
	}

	// An IPv6 host that comes with a second address is held at all of them.
	getAs(t, base, "/mcp", "2001:470:1:5::1", nil)
	getAs(t, base, "/mcp", "2001:470:1:5::2", nil)
	waitFor(t, func() bool { return held("2001:470:1:5::3") })

	down.Store(true)
	deployed.Store(true)
	getAs(t, base, "/mcp", "203.0.113.92", nil)
	time.Sleep(200 * time.Millisecond)
	if !held("203.0.113.92") {
		t.Error("a decoy gave way while the application was down")
	}
	down.Store(false)
	waitFor(t, func() bool { return !held("203.0.113.92") && !held("2001:470:1:5::3") })
	if _, body := getAs(t, base, "/mcp", "203.0.113.92", nil); !strings.Contains(body, "app /mcp") {
		t.Errorf("the client gets %.60q", body)
	}
	if _, body := getAs(t, base, "/mcp", "203.0.113.93", nil); !strings.Contains(body, "app /mcp") {
		t.Errorf("another client gets %.60q", body)
	}
	if !held("203.0.113.91") {
		t.Error("a client that hit another decoy was let go")
	}
}

// An application that limits requests by the address they come from, which is
// Bindii's for all of them, answers 429 for a while. That is no page
// where a decoy is, and neither is a redirect of everything during maintenance.
func TestPassingAnswersDoNotSwitchADecoyOff(t *testing.T) {
	t.Run("429", func(t *testing.T) { t.Parallel(); passingAnswer(t, http.StatusTooManyRequests) })
	t.Run("302", func(t *testing.T) { t.Parallel(); passingAnswer(t, http.StatusFound) })
}

func passingAnswer(t *testing.T, status int) {
	var limited atomic.Int64 // until when
	var n atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if time.Now().UnixNano() < limited.Load() {
			w.WriteHeader(status)
			return
		}
		if r.URL.Path == "/" {
			if n.Add(1) == 100 { // a hundred requests in the window
				limited.Store(time.Now().Add(time.Second).UnixNano())
			}
			_, _ = io.WriteString(w, "app")
			return
		}
		http.NotFound(w, r)
	}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	cfg.Scoring.Enabled = false
	srv, _ := startServer(t, cfg)
	d := srv.Deception()
	d.probeMu.Lock()
	d.recheckEvery = 50 * time.Millisecond // ten minutes have passed since the start
	d.probeMu.Unlock()
	base := "http://" + srv.Addrs()[0].String()
	waitFor(t, func() bool {
		d.probeMu.Lock()
		defer d.probeMu.Unlock()
		return len(d.clear) == len(d.decoyCfg)
	})
	time.Sleep(60 * time.Millisecond)
	for range 100 {
		getAs(t, base, "/", "203.0.113.60", nil)
	}
	if code, body := getAs(t, base, "/.env", "203.0.113.61", nil); code != 200 {
		t.Fatalf("no decoy to begin with: %d %q", code, body)
	}
	time.Sleep(2500 * time.Millisecond) // the application answers as before again
	if code, body := getAs(t, base, "/.env", "203.0.113.62", nil); !strings.Contains(body, "AWS_ACCESS_KEY_ID") {
		t.Errorf("the decoy at /.env is gone for good: %d %.60q", code, body)
	}
	if _, held := srv.Deception().Decisions().Lookup(clientFor("203.0.113.61"), "", time.Now(), decision.Skip{}); !held {
		t.Error("the attacker who hit it was let go")
	}
}

// Many servers are there before the application in them is, and answer
// everything with 404 until then. What is a page a moment later must not become
// a decoy: monitoring that asks for it would be held.
func TestNoDecoysWhileTheApplicationStarts(t *testing.T) {
	for name, reload := range map[string]bool{"start": false, "with a reload meanwhile": true} {
		t.Run(name, func(t *testing.T) { t.Parallel(); applicationStarts(t, reload) })
	}
}

func applicationStarts(t *testing.T, reload bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	cfg := deceptionConfig(t, "http://"+addr, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	srv, _ := startServer(t, cfg)
	d := srv.Deception()
	d.probeMu.Lock()
	d.probeRetry, d.appSettles = 100*time.Millisecond, 2*time.Second
	d.probeMu.Unlock()
	d.startProbe(d.ctx, &cfg)          // again, with these times
	time.Sleep(300 * time.Millisecond) // it finds nobody there
	live := func() (n int, page bool) {
		for _, d := range srv.Deception().Svc.Decoys() {
			if off, _ := d.Disabled(); !off {
				n++
				page = page || d.Path == "/actuator/env"
			}
		}
		return n, page
	}
	if ln, err = net.Listen("tcp", addr); err != nil {
		t.Skip(err) // somebody else has the port now
	}
	var ready atomic.Bool
	var first sync.Once
	app := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first.Do(func() { // a second after the check has begun
			time.AfterFunc(time.Second, func() { ready.Store(true) })
			if reload {
				time.AfterFunc(300*time.Millisecond, func() { d.Apply(&cfg) })
			}
		})
		if !ready.Load() || r.URL.Path != "/actuator/env" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "a page of the application")
	})}
	go func() { _ = app.Serve(ln) }()
	defer func() { _ = app.Close() }()
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		n, page := live()
		if page {
			t.Fatalf("a page is a decoy %s after the server was there", time.Since(start))
		}
		if n > 0 {
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatal("no decoys at all")
		}
	}
}
