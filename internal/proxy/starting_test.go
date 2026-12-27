package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// startingApp is an application that can go away, and is back at the same address
// a second before it is ready. When it is, it has a page where a decoy would be.
type startingApp struct {
	t     *testing.T
	addr  string
	srv   *http.Server
	alike atomic.Bool // it has a page that asks to wait instead of 404
	ready atomic.Bool
	asked atomic.Int64
}

func newStartingApp(t *testing.T) *startingApp {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &startingApp{t: t, addr: ln.Addr().String()}
	_ = ln.Close()
	t.Cleanup(a.down)
	return a
}

func (a *startingApp) up() {
	ln, err := net.Listen("tcp", a.addr)
	if err != nil {
		a.t.Skip(err) // somebody else has the port now
	}
	var asked atomic.Bool
	a.ready.Store(false)
	a.srv = &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.asked.Add(1)
		if a.alike.Load() {
			_, _ = io.WriteString(w, "we will be back in a moment")
			return
		}
		if asked.CompareAndSwap(false, true) {
			time.AfterFunc(time.Second, func() { a.ready.Store(true) })
		}
		if !a.ready.Load() || r.URL.Path != "/actuator/env" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "a page of the application")
	})}
	go func(s *http.Server) { _ = s.Serve(ln) }(a.srv)
}

func (a *startingApp) down() {
	if a.srv != nil {
		_ = a.srv.Close()
	}
}

// decoys returns how many there are, and whether one takes the place of the page.
func (a *startingApp) decoys(d *DeceptionService) (n int, page bool) {
	for _, dc := range d.Svc.Decoys() {
		if off, _ := dc.Disabled(); !off {
			n++
			page = page || dc.Path == "/actuator/env"
		}
	}
	return n, page
}

// watch looks on until there are decoys.
func (a *startingApp) watch(d *DeceptionService) {
	a.t.Helper()
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		n, page := a.decoys(d)
		switch {
		case page:
			a.t.Fatalf("a page is a decoy after %s", time.Since(start))
		case n > 0:
			return
		case time.Since(start) > 20*time.Second:
			a.t.Fatal("no decoys at all")
		}
	}
}

// protect starts Bindii in front of the application, with a check for decoys that
// tries again soon.
func (a *startingApp) protect(starts time.Duration, edit func(*config.Config)) (*DeceptionService, *config.Config) {
	cfg := deceptionConfig(a.t, "http://"+a.addr, config.ModeEnforce)
	cfg.Deception.ExcludeIfUpstreamServes = true
	if edit != nil {
		edit(&cfg)
	}
	srv, _ := startServer(a.t, cfg)
	d := srv.Deception()
	d.probeMu.Lock()
	d.stopProbe() // it has other times
	d.apps = nil
	d.probeRetry, d.appSettles, d.appStarts = 100*time.Millisecond, 2*time.Second, starts
	d.probeMu.Unlock()
	d.startProbe(d.ctx, &cfg)
	return d, &cfg
}

func (d *DeceptionService) anyApp(is func(appState) bool) bool {
	d.probeMu.Lock()
	defer d.probeMu.Unlock()
	for _, a := range d.apps {
		if is(a) {
			return true
		}
	}
	return false
}

func isAway(a appState) bool     { return a.away }
func isStarting(a appState) bool { return !a.settled.IsZero() }

func TestApplicationThatGoesAwayAgain(t *testing.T) {
	t.Parallel()
	a := newStartingApp(t)
	d, _ := a.protect(time.Minute, nil)
	waitFor(t, func() bool { return d.anyApp(isAway) })
	a.up()
	waitFor(t, func() bool { return d.anyApp(isStarting) })
	soon := time.Now().Add(time.Second) // half of the time it gets
	a.down()
	waitFor(t, func() bool { return d.anyApp(isAway) })
	if time.Now().After(soon) {
		t.Error("nobody looked whether it is still there")
	}
	a.up()
	a.watch(d)
}

// What another application has says nothing about the one that starts, and nor
// does a reload for a new one.
func TestApplicationThatStartsNextToOthers(t *testing.T) {
	t.Parallel()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" { // a decoy elsewhere
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(other.Close)
	for name, reload := range map[string]bool{"from the start": false, "new meanwhile": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newStartingApp(t)
			route := func(cfg *config.Config) {
				cfg.Proxy.Routes = []config.Route{
					{Host: "*", PathPrefix: "/", Upstream: "http://" + a.addr},
					{Host: "other.example", PathPrefix: "/", Upstream: other.URL},
				}
			}
			var edit func(*config.Config)
			if !reload {
				edit = route
			}
			d, cfg := a.protect(time.Minute, edit)
			waitFor(t, func() bool { return d.anyApp(isAway) })
			a.up()
			if reload {
				waitFor(t, func() bool { return d.anyApp(isStarting) })
				more := *cfg
				route(&more)
				d.Apply(&more)
			}
			a.watch(d)
		})
	}
}

func TestReloadsWhileAnApplicationStarts(t *testing.T) {
	t.Parallel()
	a := newStartingApp(t)
	d, cfg := a.protect(time.Minute, nil)
	waitFor(t, func() bool { return d.anyApp(isAway) })
	a.up()
	waitFor(t, func() bool { return d.anyApp(isStarting) })
	one := a.asked.Load() // for a check
	for range 20 {
		d.Apply(cfg)
	}
	a.watch(d)
	time.Sleep(300 * time.Millisecond)
	if n := a.asked.Load(); n > 3*one {
		t.Errorf("%d requests, and %d for one check", n, one)
	}
}

func TestApplicationWithAPageThatAsksToWait(t *testing.T) {
	t.Parallel()
	a := newStartingApp(t)
	a.alike.Store(true)
	a.up()
	d, _ := a.protect(time.Minute, nil)
	waitFor(t, func() bool { return d.anyApp(isAway) })
	a.alike.Store(false)
	a.watch(d)
}

// One that answers everything alike for good is not asked over and over again,
// and may well have 404 for everything for a while later.
func TestApplicationThatAnswersEverythingAlike(t *testing.T) {
	t.Parallel()
	var asked atomic.Int64
	var gone atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1); gone.Load() {
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)
	a := &startingApp{t: t, addr: up.Listener.Addr().String()}
	d, _ := a.protect(500*time.Millisecond, nil)
	time.Sleep(2 * time.Second)
	gone.Store(true)
	n := asked.Load()
	time.Sleep(3 * time.Second)
	if n != asked.Load() {
		t.Errorf("%d more requests", asked.Load()-n)
	}
	if n, _ := a.decoys(d); n > 0 {
		t.Errorf("%d decoys", n)
	}
}
