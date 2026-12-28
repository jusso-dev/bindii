package proxy

import (
	"bytes"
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
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// quickReaders are slowReaders that do not take minutes.
func quickReaders() *slowReaders {
	return &slowReaders{often: 50 * time.Millisecond, few: 3, many: 100, turns: 100, long: 3 * time.Second, short: 200 * time.Millisecond}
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
			took := max(time.Since(start), r.long) // more on a slow machine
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
			if d := time.Since(start); d > took*5/6 {
				t.Errorf("more than a few ended only after %s, one alone after %s", d, took)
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
		s.engine.readers.long, s.engine.readers.short = 20*time.Second, time.Second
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
	s := &slowReaders{few: 3, many: 10, turns: 2000, long: time.Hour, short: time.Minute}
	for range 1000 {
		s.tooLong("192.0.2.1", true, usual, time.Second)
	}
	if s.tooLong("192.0.2.2", true, usual, 2*time.Minute) {
		t.Error("the only one of another client ended after the short time")
	}
	if !s.tooLong("192.0.2.1", false, usual, 2*time.Minute) || s.tooLong("192.0.2.1", false, itsTurn, 2*time.Minute) {
		t.Error("one of the thousand did not, or one that may be patient did")
	}
	for i := range 3 {
		for range 3 {
			s.tooLong(fmt.Sprint(i), true, usual, time.Second)
		}
	}
	if !s.tooLong("192.0.2.2", false, usual, 2*time.Minute) {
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

// Over HTTP/2, a client sees the status of a response that it does not take.
// What it did is on record all the same, and soon, whoever has answered.
func TestRequestsWithRefusedResponsesAreRecorded(t *testing.T) {
	page := strings.Repeat("not here ", 2000)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/copied":
			_, _ = io.Copy(w, struct{ io.Reader }{strings.NewReader(page)})
		case "/file":
			http.ServeContent(w, r, "a.html", time.Time{}, strings.NewReader(page))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not here")
		}
	}))
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	cfg.Inspection.Budget = config.Duration(50 * time.Millisecond)
	srv, rec := startServer(t, cfg)
	embedded := NewEngine(Settings{Budget: time.Second}, quietLog())
	rec2 := &clientRecorder{}
	embedded.AddObserver(rec2)
	app := httptest.NewUnstartedServer(embedded.Handler(up.Config.Handler))
	app.EnableHTTP2 = true
	app.StartTLS()
	t.Cleanup(func() { app.CloseClientConnections(); app.Close() })
	for name, c := range map[string]struct {
		addr, path string
		rec        *clientRecorder
	}{
		"the application":           {srv.Addrs()[1].String(), "/nothing", rec},
		"a decoy":                   {srv.Addrs()[1].String(), "/.env", rec},
		"in an application":         {app.Listener.Addr().String(), "/nothing", rec2},
		"in an application, copied": {app.Listener.Addr().String(), "/copied", rec2},
		"in an application, a file": {app.Listener.Addr().String(), "/file", rec2},
	} {
		h := dialH2Raw(t, c.addr) // opens no window
		before := c.rec.count()
		const n = 30
		for range n {
			h.request(t, c.path)
		}
		start := time.Now()
		waitFor(t, func() bool { return c.rec.count()-before == n })
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: only after %s", name, d)
		}
		_ = h.c.Close()
		time.Sleep(200 * time.Millisecond)
		if got := c.rec.count() - before; got != n {
			t.Errorf("%s: %d records of %d requests", name, got, n)
		}
	}
}

// Nor can answers of Bindii itself be left lying about.
func TestRefusedOwnAnswersEnd(t *testing.T) {
	srv, _, secure := readersServer(t)
	c := dialH2Raw(t, secure)
	defer func() { _ = c.c.Close() }()
	const n = 40
	for range n {
		c.request(t, challengePath)
	}
	ended := 0
	_ = c.c.SetReadDeadline(time.Now().Add(8 * time.Second))
	for ended < n {
		f, err := c.fr.ReadFrame()
		if err != nil {
			t.Fatalf("%d of %d ended: %v", ended, n, err)
		}
		if f.Header().Type.String() == "RST_STREAM" {
			ended++
		}
	}
	if n := srv.engine.readers.count(); n != 0 {
		t.Errorf("%d still count", n)
	}
}

// A connection that is stuck sends nothing, however long it has tried.
func TestStuckConnectionIsNotSending(t *testing.T) {
	w := testTable(10).add(&fakeConn{from: "198.51.100.7:1"}, quickReaders())
	w.pending.since.Store(ticks())
	if !w.sending(time.Minute) {
		t.Error("a write has just begun")
	}
	w.pending.since.Store(ticks() - int64(4*time.Minute))
	if w.sending(time.Minute) {
		t.Error("a write that has waited for four minutes counts")
	}
	w.sent.Store(ticks() - int64(time.Second))
	if !w.sending(time.Minute) {
		t.Error("something was sent a second ago")
	}
}

// Without its length, a decoy differs from a file over HTTP/2.
func TestOwnPagesHaveALength(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	srv, _ := startServer(t, cfg)
	client := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- test
	defer client.CloseIdleConnections()
	for _, p := range []string{"/.env", challengePath} {
		waitFor(t, func() bool {
			resp, err := client.Get("https://" + srv.Addrs()[1].String() + p)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp.ProtoMajor == 2 && len(b) > 0 && resp.ContentLength == int64(len(b))
		})
	}
}

// What a client only announces takes up nothing.
func TestReadUpTo(t *testing.T) {
	for _, c := range []struct{ sent, limit, want, most int }{
		{0, 64 << 10, 0, 4 << 10}, {5, 64 << 10, 5, 4 << 10}, {5000, 64 << 10, 5000, 16 << 10}, {100 << 10, 64 << 10, 64 << 10, 64 << 10}, {10, 3, 3, 3}, {1 << 20, 1 << 20, 1 << 20, 1 << 20},
	} {
		b, err := readUpTo(iotest.OneByteReader(bytes.NewReader(make([]byte, c.sent))), int64(c.limit))
		if len(b) != c.want || cap(b) > c.most || (err != nil) != (c.sent < c.limit) {
			t.Errorf("%d of at most %d: %d bytes in %d, %v", c.sent, c.limit, len(b), cap(b), err)
		}
	}
}

// A scan is held as soon as any other if it takes no bodies, or takes them late.
func TestScansThatTakeNoBodiesAreHeld(t *testing.T) {
	var reached atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "not found\n")
	}))
	defer up.Close()
	cfg := scoringConfig(t, up.URL, config.ModeEnforce)
	cfg.TLS = identityConfig(t, up.URL).TLS
	cfg.Deception.Enabled = false
	cfg.Scenarios.Dirs, cfg.Scenarios.FeedDirs = nil, nil
	srv, _ := startServer(t, cfg)
	h := dialH2Raw(t, srv.Addrs()[1].String()) // opens no window
	defer func() { _ = h.c.Close() }()
	go func() { _, _ = io.Copy(io.Discard, h.c) }()
	const asked = 200
	for i := range asked {
		h.request(t, fmt.Sprintf("/%s-%d", strings.Repeat(string(rune('a'+i%26)), 3+i%5), i*7919%1000))
		time.Sleep(20 * time.Millisecond)
	}
	// Thirty paths are enough, and it takes a second until each is on record.
	if n := reached.Load(); n > 130 {
		t.Errorf("%d of %d requests reached the application", n, asked)
	}
}

// readerFrom is a writer that copies by itself, as that of net/http does.
type readerFrom struct {
	*httptest.ResponseRecorder
	calls int
}

func (w *readerFrom) ReadFrom(r io.Reader) (int64, error) {
	w.calls++
	return io.Copy(w.Body, r)
}

// What is copied in parts is all there, and ends where it should.
func TestCopiesInParts(t *testing.T) {
	for _, size := range []int{0, 1, partSize - 1, partSize, partSize + 1, 3*partSize + 7} {
		for _, limit := range []int{-1, 0, 5, partSize, partSize + 1, 10 * partSize} {
			data := bytes.Repeat([]byte("kettle "), size/7+1)[:size]
			w := &readerFrom{ResponseRecorder: httptest.NewRecorder()}
			rw := &respWriter{w: w}
			var src io.Reader = bytes.NewReader(data)
			want, rest := data, src
			if limit >= 0 {
				src, want = io.LimitReader(src, int64(limit)), data[:min(size, limit)]
			}
			n, err := rw.ReadFrom(src)
			rw.pending.stop()
			left, _ := io.ReadAll(rest)
			if err != nil || n != int64(len(want)) || rw.bytes != n || !bytes.Equal(w.Body.Bytes(), want) || len(left) != size-len(want) {
				t.Errorf("%d bytes, limit %d: %d, %v, %d in the body, %d left", size, limit, n, err, w.Body.Len(), len(left))
			}
			if most := size/partSize + 1; w.calls > most {
				t.Errorf("%d bytes, limit %d: %d calls", size, limit, w.calls)
			}
		}
	}
}

// slowSource gives a part now and then.
type slowSource struct {
	parts int
	pause time.Duration
}

func (s *slowSource) Read(b []byte) (int, error) {
	if s.parts == 0 {
		return 0, io.EOF
	}
	s.parts--
	time.Sleep(s.pause)
	return copy(b, "some part of it "), nil
}

// An application that takes its time is no client that does not read.
func TestSlowApplicationIsRecordedAtTheEnd(t *testing.T) {
	t.Parallel()
	e := NewEngine(Settings{Budget: time.Second}, quietLog())
	seen := make(chan ResponseMeta, 4)
	e.AddObserver(ObserverFunc(func(rc *RequestContext) { seen <- *rc.Response }))
	srv := httptest.NewServer(e.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.Copy(w, &slowSource{8, 250 * time.Millisecond})
	})))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if m := <-seen; n != 8*16 || m.Bytes != n || m.Duration < 2*time.Second {
		t.Errorf("the client got %d bytes; %d are on record after %s", n, m.Bytes, m.Duration)
	}
}

// A proxy in front has the responses of many, so any number of them may wait for
// the long time, over HTTP/2 as well.
func TestResponsesToAProxyInFrontMayWait(t *testing.T) {
	for addr, proxy := range map[string]bool{"10.0.0.1:1": true, "198.51.100.7:1": false} {
		s := &slowReaders{few: 3, many: 10, turns: 20, long: time.Hour, short: time.Minute}
		w := testTable(1000).add(&fakeConn{from: addr}, s)
		rw := &respWriter{w: httptest.NewRecorder()}
		s.response(rw, w.client, w)
		for name, p := range map[string]*pendingWrite{"HTTP/1.1": &w.pending, "HTTP/2": &rw.pending} {
			for range 30 {
				s.tooLong(name, true, p.patient(), time.Second)
			}
			if got := s.tooLong(name, false, p.patient(), 2*time.Minute); got == proxy {
				t.Errorf("%s to %s: cut off after two minutes: %t", name, addr, got)
			}
		}
	}
}
