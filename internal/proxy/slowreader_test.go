package proxy

import (
	"context"
	"crypto/tls"
	"errors"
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
)

// quickReaders are slowReaders that do not take minutes.
func quickReaders() *slowReaders {
	return &slowReaders{often: 50 * time.Millisecond, few: 3, many: 100, long: 3 * time.Second, short: 200 * time.Millisecond}
}

// readersServer starts a server with quick limits in front of an application
// that has much to say at /much, a little at /little, and else what it is asked for.
func readersServer(t *testing.T) (srv *Server, plain, secure string) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Upgrade") != "":
			c, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			for err == nil {
				_, err = brw.Write(make([]byte, 32<<10))
			}
		case r.URL.Path == "/much":
			for b := make([]byte, 32<<10); ; {
				if _, err := w.Write(b); err != nil {
					return
				}
			}
		case r.URL.Path == "/little":
			_, _ = io.WriteString(w, strings.Repeat("little ", 560))
		default:
			_, _ = io.WriteString(w, "here")
		}
	}))
	t.Cleanup(up.Close)
	cfg := identityConfig(t, up.URL) // with a TLS listener
	cfg.Deception.Enabled = false
	cfg.Inspection.Budget = config.Duration(50 * time.Millisecond)
	srv, _ = startServerWith(t, cfg, func(s *Server) {
		s.engine.readers = quickReaders()
		s.conns.exempt = func(netip.Addr) bool { return false } // this machine is no proxy in front
	})
	return srv, srv.Addrs()[0].String(), srv.Addrs()[1].String()
}

// stall opens a connection, sends a request and reads nothing of the response.
// The function returned reports whether the connection is at its end.
func stall(t *testing.T, addr string, secure bool, request string) (ended func() bool) {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	_ = raw.(*net.TCPConn).SetReadBuffer(4 << 10)
	c := raw
	if secure {
		c = tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- test
	}
	if _, err := io.WriteString(c, request); err != nil {
		t.Fatal(err)
	}
	return func() bool {
		// Data that waits to be read hides the end from a reader, but not from
		// a writer.
		_ = raw.SetWriteDeadline(time.Now().Add(time.Second))
		_, err := raw.Write([]byte("x"))
		return err != nil
	}
}

const getMuch = "GET /much HTTP/1.1\r\nHost: app\r\nUser-Agent: t\r\n\r\n"

// A response that its client does not read ends at some point, and all but a few
// of a client end soon. Nothing else would end them.
func TestResponsesThatNobodyReadsEnd(t *testing.T) {
	for name, c := range map[string]struct {
		secure  bool
		request string
	}{
		"HTTP/1.1":  {false, getMuch},
		"TLS":       {true, getMuch},
		"WebSocket": {false, "GET /ws HTTP/1.1\r\nHost: app\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"},
		// The handler of each of these is done before the client gets it, and
		// together they are more than the system keeps for a connection.
		"many small responses": {false, strings.Repeat("GET /little HTTP/1.1\r\nHost: app\r\nUser-Agent: t\r\n\r\n", 3000)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, plain, secure := readersServer(t)
			addr := plain
			if c.secure {
				addr = secure
			}
			r := srv.engine.readers
			start := time.Now()
			alone := stall(t, addr, c.secure, c.request)
			for time.Since(start) < r.long*2/3 {
				if alone() {
					t.Fatalf("one response ended after %s", time.Since(start))
				}
				time.Sleep(50 * time.Millisecond)
			}
			waitFor(t, alone)
			if n := r.ended.Load(); n != 1 {
				t.Errorf("%d ended", n)
			}

			start = time.Now()
			var ends []func() bool
			const more = 3
			for range r.few + more {
				ends = append(ends, stall(t, addr, c.secure, c.request))
			}
			waitFor(t, func() bool { return r.ended.Load() >= 1+more })
			if d := time.Since(start); d > r.long*5/6 {
				t.Errorf("more than a few ended only after %s", d)
			}
			for _, ended := range ends {
				waitFor(t, ended)
			}
			if d := time.Since(start); d < r.long {
				t.Errorf("the last few ended after %s", d)
			}
			waitFor(t, func() bool { return r.count() == 0 })
			resp, err := http.Get("http://" + plain + "/") // #nosec G107 -- loopback
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("afterwards: %v %v", resp, err)
			}
			_ = resp.Body.Close()
		})
	}
}

// Whoever reads slowly, or takes a break now and then, gets everything.
func TestSlowReadersGetEverything(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 24<<20))
	}))
	t.Cleanup(up.Close)
	cfg := identityConfig(t, up.URL)
	cfg.Deception.Enabled = false
	srv, _ := startServerWith(t, cfg, func(s *Server) {
		s.engine.readers = quickReaders()
		s.engine.readers.short = 600 * time.Millisecond
		s.conns.exempt = func(netip.Addr) bool { return false }
	})
	for proto, h2 := range map[string]bool{"HTTP/1.1": false, "HTTP/2.0": true} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2} // #nosec G402 -- test
			defer tr.CloseIdleConnections()
			errs := make(chan error)
			const n = 6 // more than a few
			for range n {
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+srv.Addrs()[1].String()+"/", nil)
					resp, err := tr.RoundTrip(req)
					if err != nil {
						errs <- err
						return
					}
					defer func() { _ = resp.Body.Close() }()
					got := int64(0)
					for err == nil {
						var m int64
						m, err = io.CopyN(io.Discard, resp.Body, 2<<20)
						got += m
						time.Sleep(200 * time.Millisecond)
					}
					if !errors.Is(err, io.EOF) || got != 24<<20 || resp.Proto != proto {
						errs <- fmt.Errorf("%s: %d bytes, %w", resp.Proto, got, err)
						return
					}
					errs <- nil
				}()
			}
			for range n {
				if err := <-errs; err != nil {
					t.Error(err)
				}
			}
			if n := srv.engine.readers.ended.Load(); n != 0 {
				t.Errorf("%d ended", n)
			}
		})
	}
}

// Over HTTP/2 a client can refuse any number of responses on one connection,
// and go on with others.
func TestRefusedHTTP2ResponsesEnd(t *testing.T) {
	for _, path := range []string{"/much", "/little"} {
		t.Run(path, func(t *testing.T) {
			srv, _, secure := readersServer(t)
			c := dialH2Raw(t, secure) // opens no window
			defer func() { _ = c.c.Close() }()
			reset := map[uint32]bool{}
			const n = 40
			for range n {
				c.request(t, path)
			}
			_ = c.c.SetReadDeadline(time.Now().Add(5 * time.Second))
			for len(reset) < n {
				f, err := c.fr.ReadFrame()
				if err != nil {
					t.Fatalf("%d of %d responses ended: %v", len(reset), n, err)
				}
				if f.Header().Type.String() == "RST_STREAM" {
					reset[f.Header().StreamID] = true
				}
			}
			_ = c.c.SetReadDeadline(time.Time{})
			waitFor(t, func() bool { return srv.engine.readers.count() == 0 })
			if st := c.status(t, "/"); st != "200" {
				t.Errorf("another request on the connection: %s", st)
			}
		})
	}
}

// slowLine is a connection that brings so many bytes per second.
type slowLine struct {
	net.Conn
	rate int
}

func (c slowLine) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b[:min(len(b), 4<<10)])
	time.Sleep(time.Duration(n) * time.Second / time.Duration(c.rate))
	return n, err
}

// A page with many pictures, over HTTP/2 and a slow line: each has to wait for
// its turn, some for much longer than the short time. All of them arrive.
func TestPicturesOverASlowLineArrive(t *testing.T) {
	const pictures, size, rate = 60, 40 << 10, 600 << 10 // four seconds
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(make([]byte, size))
	}))
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	cfg.Deception.Enabled = false
	srv, _ := startServerWith(t, cfg, func(s *Server) {
		s.engine.readers = quickReaders()
		s.engine.readers.long = 20 * time.Second
		s.conns.exempt = func(netip.Addr) bool { return false }
	})
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- test
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			_ = c.(*net.TCPConn).SetReadBuffer(16 << 10)
			return slowLine{c, rate}, nil
		}}
	defer tr.CloseIdleConnections()
	get := func(i int) error {
		resp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, fmt.Sprintf("https://%s/%d.jpg", srv.Addrs()[1], i), nil))
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != size || resp.ProtoMajor != 2 {
			return fmt.Errorf("%s: %d bytes, %w", resp.Proto, n, err)
		}
		return nil
	}
	if err := get(0); err != nil { // and there is one connection now
		t.Fatal(err)
	}
	errs := make(chan error)
	for i := range pictures {
		go func() { errs <- get(i) }()
	}
	bad := 0
	for range pictures {
		if err := <-errs; err != nil {
			if bad++; bad == 1 {
				t.Error(err)
			}
		}
	}
	if n := srv.engine.readers.ended.Load(); bad+int(n) != 0 { // #nosec G115 -- a few
		t.Errorf("%d of %d pictures broken, %d ended", bad, pictures, n)
	}
}

// One client that lets thousands of responses wait does not take the long wait
// from others.
func TestOneClientDoesNotShortenTheWaitOfOthers(t *testing.T) {
	s := &slowReaders{few: 3, many: 10, long: time.Hour, short: time.Minute}
	for range 1000 {
		s.tooLong("192.0.2.1", true, false, time.Second)
	}
	if s.tooLong("192.0.2.2", true, false, 2*time.Minute) {
		t.Error("the only one of another client ended after the short time")
	}
	if !s.tooLong("192.0.2.1", false, false, 2*time.Minute) || s.tooLong("192.0.2.1", false, true, 2*time.Minute) {
		t.Error("one of the thousand did not, or one that may be patient did")
	}
	for i := range 3 {
		for range 3 {
			s.tooLong(fmt.Sprint(i), true, false, time.Second)
		}
	}
	if !s.tooLong("192.0.2.2", false, false, 2*time.Minute) {
		t.Error("many clients with a few each do not count")
	}
	for range 999 {
		s.over("192.0.2.1")
	}
	for i := range 3 {
		for range 3 {
			s.over(fmt.Sprint(i))
		}
	}
	if s.total != 0 || len(s.of) != 0 {
		t.Errorf("%d of %d clients are left", s.total, len(s.of))
	}
}
