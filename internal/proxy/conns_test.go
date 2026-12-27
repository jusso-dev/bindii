package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeConn is a connection from somewhere.
type fakeConn struct {
	net.Conn
	from   string
	closed atomic.Bool
}

func (c *fakeConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.from))
}
func (c *fakeConn) Close() error { c.closed.Store(true); return nil }

func testTable(limit int) *connTable {
	return newConnTable(limit, func(a netip.Addr) bool { return a.IsPrivate() }, quietLog())
}

// have opens n connections from an address. Each has waited for age for a
// request, or has one under way if that is 0.
func have(t *connTable, n int, from string, age time.Duration) (out []*fakeConn) {
	for i := range n {
		c := &fakeConn{from: fmt.Sprintf("%s:%d", from, 1024+i)}
		w := t.add(c, quickReaders())
		w.idle.Store(0)
		if age > 0 {
			w.idle.Store(ticks() - int64(age))
		}
		out = append(out, c)
	}
	return out
}

func gone(cs []*fakeConn) (n int) {
	for _, c := range cs {
		if c.closed.Load() {
			n++
		}
	}
	return n
}

// Whoever has most connections loses those that wait for a request, the ones
// that have waited longest first, and nobody else does.
func TestWhoeverHasMostConnectionsLosesThem(t *testing.T) {
	tb := testTable(100)
	few := have(tb, 5, "192.0.2.1", time.Minute)
	busy := have(tb, 20, "192.0.2.2", 0)
	fresh := have(tb, 5, "198.51.100.7", time.Millisecond)
	old := have(tb, 30, "198.51.100.7", 40*time.Second)
	many := have(tb, 40, "198.51.100.7", 20*time.Second)
	if n := gone(old) + gone(many); n != 0 {
		t.Fatalf("%d closed within the limit", n)
	}
	last := have(tb, 1, "192.0.2.3", time.Minute)
	if gone(few)+gone(busy)+gone(fresh)+gone(last) != 0 || gone(old) != 11 || gone(many) != 0 {
		t.Errorf("closed: few %d, busy %d, fresh %d, last %d, old %d, many %d", gone(few), gone(busy), gone(fresh), gone(last), gone(old), gone(many))
	}
	if n := tb.load.Load(); n != 90 || int(tb.closed.Load()) != 11 {
		t.Errorf("%d are left, %d closed", n, tb.closed.Load())
	}
}

// Requests under way go on, unless there are twice as many as there may be and
// one client on the internet has a big part of them.
func TestRequestsUnderWayGoOn(t *testing.T) {
	for name, c := range map[string]struct {
		from string
		ends bool
	}{
		"client":            {"198.51.100.7", true},
		"IPv6 client":       {"2001:db8::7", true},
		"a load balancer's": {"10.1.2.3", false},
	} {
		t.Run(name, func(t *testing.T) {
			tb := testTable(100)
			from := c.from
			if a := netip.MustParseAddr(from); a.Is6() {
				from = "[" + from + "]"
			}
			others := []*fakeConn{}
			for i := range 50 {
				others = append(others, have(tb, 1, fmt.Sprintf("192.0.2.%d", i+1), 0)...)
			}
			his := have(tb, 150, from, 0)
			time.Sleep(2 * lookAgain)
			if n := gone(his) + gone(others); n != 0 {
				t.Fatalf("%d closed at twice the limit", n)
			}
			his = append(his, have(tb, 50, from, 0)...)
			if c.ends {
				waitFor(t, func() bool { return gone(his) > 0 })
			}
			time.Sleep(2 * lookAgain)
			if n := gone(his); n > 0 != c.ends || n > 100 || gone(others) != 0 {
				t.Errorf("closed: %d, and %d of others", n, gone(others))
			}
		})
	}
	// Many clients with a few each.
	tb := testTable(100)
	var all []*fakeConn
	for i := range 300 {
		all = append(all, have(tb, 1, fmt.Sprintf("192.0.%d.%d", 2+i/200, i%200+1), 0)...)
	}
	time.Sleep(2 * lookAgain)
	if n := gone(all); n != 0 {
		t.Errorf("%d of many clients closed", n)
	}
}

// Over HTTP/2, a connection counts with its requests, and any request with a
// body counts for that.
func TestHTTP2RequestsCount(t *testing.T) {
	get, post := httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x"))
	get2 := httptest.NewRequest(http.MethodGet, "/", nil)
	get2.ProtoMajor = 2
	long2 := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x"))
	long2.ProtoMajor, long2.ContentLength = 2, -1
	for i, r := range []*http.Request{get, post, get2, long2} {
		tb := testTable(100)
		w := tb.add(&fakeConn{from: "198.51.100.7:1"}, quickReaders())
		done := tb.request(w, r)
		if n := tb.load.Load(); n != []int64{1, 2, 2, 3 + uploadCounts}[i] {
			t.Errorf("request %d: %d", i, n)
		}
		if again := tb.request(w, r); i == 3 && tb.load.Load() != 5+uploadCounts { // there is one buffer for all
			t.Errorf("two uploads: %d", tb.load.Load())
		} else {
			again()
		}
		if done(); tb.load.Load() != 1 || w.more.Load() != 0 {
			t.Errorf("request %d: %d afterwards", i, tb.load.Load())
		}
	}
	tb := testTable(100)
	others := have(tb, 20, "192.0.2.1", 0)
	c := &fakeConn{from: "198.51.100.7:1"}
	w := tb.add(c, quickReaders())
	w.idle.Store(0)
	var done []func()
	for range 179 {
		done = append(done, tb.request(w, get2))
	}
	if time.Sleep(2 * lookAgain); c.closed.Load() {
		t.Fatal("closed at twice the limit")
	}
	done = append(done, tb.request(w, get2))
	waitFor(t, c.closed.Load)
	if n := gone(others); n != 0 {
		t.Errorf("%d of others closed", n)
	}
	_ = w.Close() // as the server does
	for _, f := range done {
		f()
	}
	if n := tb.load.Load(); n != 20 {
		t.Errorf("%d count, want 20", n)
	}
}

// The real server: somebody opens connections and leaves them there. Another
// visitor goes on over a connection of their own, and a download goes on too.
func TestIdleConnectionsMakeRoom(t *testing.T) {
	for name, secure := range map[string]bool{"HTTP/1.1": false, "TLS": true} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/download" {
					_, _ = io.WriteString(w, "first ")
					_ = http.NewResponseController(w).Flush()
					<-release
				}
				_, _ = io.WriteString(w, "last")
			}))
			defer up.Close()
			cfg := identityConfig(t, up.URL)
			cfg.Deception.Enabled = false
			cfg.Server.MaxConnections = 64
			srv, _ := startServerWith(t, cfg, func(s *Server) { s.conns.exempt = func(netip.Addr) bool { return false } })
			addr, scheme := srv.Addrs()[0].String(), "http://"
			if secure {
				addr, scheme = srv.Addrs()[1].String(), "https://"
			}
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- test
			defer client.CloseIdleConnections()
			download, err := client.Get(scheme + addr + "/download")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = download.Body.Close() }()
			ask := func(c net.Conn) error {
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: app\r\nUser-Agent: t\r\n\r\n")
				_, err := io.ReadAtLeast(c, make([]byte, 4096), 20)
				return err
			}
			for i := range 100 {
				var c net.Conn
				c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = c.Close() }()
				if secure {
					c = tls.Client(c, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- test
				}
				if i%3 == 0 {
					continue // says nothing at all
				}
				if err := ask(c); err != nil {
					t.Fatalf("connection %d: %v", i, err)
				}
				if i == 60 {
					time.Sleep(waitsLess + 100*time.Millisecond)
				}
			}
			waitFor(t, func() bool { return srv.conns.load.Load() <= 64 })
			if srv.conns.closed.Load() == 0 {
				t.Error("none closed")
			}
			resp, err := client.Get(scheme + addr + "/")
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("another visitor: %v %v", resp, err)
			}
			_ = resp.Body.Close()
			close(release)
			if b, err := io.ReadAll(download.Body); err != nil || string(b) != "first last" {
				t.Errorf("the download: %q %v", b, err)
			}
			client.CloseIdleConnections()
		})
	}
}

// All that was open is forgotten when it has ended, whichever way it did.
func TestConnectionsAreForgotten(t *testing.T) {
	srv, plain, secure := readersServer(t)
	var clients []*http.Transport
	for range 3 {
		for _, u := range []string{"http://" + plain, "https://" + secure} {
			for _, h2 := range []bool{false, true} {
				tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2} // #nosec G402 -- test
				for _, p := range []string{"/", "/little", "/much"} {
					ctx, cancel := context.WithCancel(context.Background())
					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u+p, nil)
					resp, err := tr.RoundTrip(req)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = io.CopyN(io.Discard, resp.Body, 100)
					cancel()
					_ = resp.Body.Close()
				}
				clients = append(clients, tr)
			}
		}
		c, err := net.Dial("tcp", plain)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: app\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_, _ = io.ReadFull(c, make([]byte, 100))
		_ = c.Close()
	}
	waitFor(t, func() bool {
		for _, tr := range clients { // a connection is not idle at once
			tr.CloseIdleConnections()
		}
		return srv.conns.load.Load() == 0
	})
	srv.conns.mu.Lock()
	defer srv.conns.mu.Unlock()
	if n := len(srv.conns.open); n != 0 {
		t.Errorf("%d are still in the table", n)
	}
}

func TestConnectionLimit(t *testing.T) {
	const mb = 1 << 20
	for _, c := range []struct {
		memory, state, files uint64
		want                 int
	}{
		{0, 256 * mb, 0, 16384},
		{768 * mb, 256 * mb, 1 << 20, 2389}, // the Helm chart
		{768 * mb, 128 * mb, 1 << 20, 3072}, // the Compose example
		{512 * mb, 256 * mb, 1 << 20, 1024},
		{1024 * mb, 256 * mb, 65536, 3754}, // a small machine
		{64 << 30, 256 * mb, 65536, 13107}, // the service of the packages on a big one
		{256 * mb, 256 * mb, 0, 256},       // more state than there is room for
		{0, 256 * mb, 1024, 204},           // or the descriptors are used up
		{0, 256 * mb, 1<<64 - 1, 16384},    // no limit for descriptors, but the memory is unknown
		{64 << 30, 256 * mb, 0, 16384},     // the descriptors are unknown
		{1 << 62, 256 * mb, 1 << 62, 1<<31 - 1},
	} {
		if got := autoConnLimit(c.memory, c.state, c.files); got != c.want {
			t.Errorf("%d bytes, %d of state, %d files: %d, want %d", c.memory, c.state, c.files, got, c.want)
		}
	}
	if connLimit(1000, 256) != 1000 || connLimit(0, 256) < minConns {
		t.Errorf("configured %d, automatic %d", connLimit(1000, 256), connLimit(0, 256))
	}
}

// If the requests under way are too many by themselves, closing the connections
// of others helps nobody: a request may be on its way over each of them.
func TestOthersKeepTheirConnections(t *testing.T) {
	tb := testTable(100)
	busy := have(tb, 110, "198.51.100.7", 0)
	visitors := []*fakeConn{}
	for i := range 40 {
		visitors = append(visitors, have(tb, 1, fmt.Sprintf("192.0.2.%d", i+1), 30*time.Second)...)
	}
	pool := have(tb, 20, "10.0.0.1", 5*time.Second) // of a load balancer
	time.Sleep(3 * lookAgain)
	if n := gone(visitors) + gone(pool) + gone(busy); n != 0 {
		t.Fatalf("%d closed for nothing", n)
	}
	// Beyond twice the limit, it is his turn first.
	more := have(tb, 60, "198.51.100.7", 0)
	waitFor(t, func() bool { return gone(busy)+gone(more) > 0 })
	if n := gone(pool); n != 0 {
		t.Errorf("%d of the load balancer's closed, which a request may be on its way over", n)
	}
}

// Nor does it help beyond twice the limit if nobody has a big part of them: a
// site with many open WebSockets, for example.
func TestManyBusyClientsCostNobodyAConnection(t *testing.T) {
	tb := testTable(100)
	for i := range 230 {
		have(tb, 1, fmt.Sprintf("198.51.%d.%d", 100+i/200, i%200+1), 0)
	}
	visitors := []*fakeConn{}
	for i := range 40 {
		visitors = append(visitors, have(tb, 1, fmt.Sprintf("192.0.2.%d", i+1), 30*time.Second)...)
	}
	pool := have(tb, 20, "10.0.0.1", 30*time.Second)
	time.Sleep(3 * lookAgain)
	if n, m := gone(visitors), gone(pool); n+m != 0 {
		t.Errorf("%d of 40 visitors and %d of 20 of the load balancer's closed for nothing", n, m)
	}
}

// Somebody with a slow line needs more than a second to send the first request,
// and somebody who fills in a form is about to send it.
func TestFewConnectionsMayWait(t *testing.T) {
	tb := testTable(100)
	slow := []*fakeConn{}
	for i := range 101 {
		slow = append(slow, have(tb, 1, fmt.Sprintf("192.0.2.%d", i+1), 5*time.Second)...)
	}
	time.Sleep(2 * lookAgain)
	if n := gone(slow); n != 0 {
		t.Errorf("%d closed after five seconds", n)
	}
	old := have(tb, 1, "192.0.2.200", waits+time.Second)
	waitFor(t, func() bool { return gone(old) == 1 })
}

// Behind a load balancer with the PROXY protocol, a connection counts for who is
// behind it.
func TestConnectionsWithTheProxyProtocol(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	cfg.TLS.Enabled, cfg.Deception.Enabled = false, false
	cfg.Server.TrustedProxies, cfg.Server.ProxyProtocol = []string{"127.0.0.1"}, true
	cfg.Server.MaxConnections = 64
	srv, _ := startServer(t, cfg)
	open := func(from string) net.Conn {
		c, err := net.Dial("tcp", srv.Addrs()[0].String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_, _ = fmt.Fprintf(c, "PROXY TCP4 %s 127.0.0.1 40000 80\r\nGET / HTTP/1.1\r\nHost: x\r\nUser-Agent: t\r\n\r\n", from)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		return c
	}
	var others []net.Conn
	for i := range 10 {
		others = append(others, open(fmt.Sprintf("192.0.2.%d", i+1)))
	}
	for range 60 {
		open("198.51.100.7")
	}
	waitFor(t, func() bool { return srv.conns.load.Load() <= 64 })
	for i, c := range others {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		var ne net.Error
		if _, err := c.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("visitor %d has lost the only connection: %v", i, err)
		}
	}
}

// The limit for the garbage collector is not the memory that there is.
func TestCollectBeforeDoesNotCountAsMemory(t *testing.T) {
	before, old := memoryLimit(), debug.SetMemoryLimit(-1)
	defer func() { debug.SetMemoryLimit(old); collectLimit.Store(0) }()
	collectLimit.Store(400 << 20)
	debug.SetMemoryLimit(400 << 20)
	if got := memoryLimit(); got != before {
		t.Errorf("%d, was %d", got, before)
	}
	debug.SetMemoryLimit(300 << 20) // GOMEMLIMIT
	if got := memoryLimit(); got != 300<<20 {
		t.Errorf("%d with a limit of 300 MB", got)
	}
}
