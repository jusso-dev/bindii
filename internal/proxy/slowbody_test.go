package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/identity"
)

// steps is a request body that arrives in parts, each after a pause.
type steps struct {
	ctx   context.Context
	pause time.Duration
	parts int
	part  string
}

func (s *steps) Read(p []byte) (int, error) {
	if s.parts == 0 {
		return 0, io.EOF
	}
	select {
	case <-time.After(s.pause):
	case <-s.ctx.Done():
		return 0, s.ctx.Err()
	}
	s.parts--
	return copy(p, s.part), nil
}

// An upload may take as long as it needs, provided that it goes on. A client
// that stops, or only keeps the connection busy, is cut off.
func TestSlowRequestBodies(t *testing.T) {
	const limit = 300 * time.Millisecond
	part := strings.Repeat("x", 1000)
	for name, c := range map[string]struct {
		pause time.Duration
		parts int
		part  string
		path  string
		want  int
	}{
		"long upload":               {limit / 5, 25, part, "/", http.StatusOK},
		"application that is slow":  {0, 8000, part, "/slow", http.StatusOK},
		"client that stops":         {10 * limit, 1, part, "/", http.StatusRequestTimeout},
		"client that only trickles": {limit / 5, 200, "x", "/", http.StatusRequestTimeout},
	} {
		for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
			t.Run(name+" "+proto, func(t *testing.T) {
				t.Parallel()
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/slow" {
						time.Sleep(3 * limit) // before it reads anything
					}
					if n, err := io.Copy(io.Discard, r.Body); err == nil {
						_, _ = fmt.Fprint(w, n)
					}
				}))
				defer up.Close()
				rt := mustRouter(t, RouterOptions{DefaultUpstream: up.URL})
				front := httptest.NewUnstartedServer(limitBodies(NewEngine(Settings{Budget: time.Second, MaxBodyInspect: 1 << 10}, quietLog()).Handler(rt), limit, 4000))
				front.Config.ReadTimeout = limit
				front.EnableHTTP2 = proto == "HTTP/2.0"
				front.StartTLS()
				defer front.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, front.URL+c.path, &steps{ctx, c.pause, c.parts, c.part})
				start := time.Now()
				resp, err := front.Client().Do(req)
				if err != nil {
					if c.want == http.StatusOK || time.Since(start) > 5*time.Second {
						t.Fatalf("after %s: %v", time.Since(start), err)
					}
					return // over HTTP/1.1 the client may see the connection end first
				}
				defer func() { _ = resp.Body.Close() }()
				b, _ := io.ReadAll(resp.Body)
				if resp.Proto != proto || resp.StatusCode != c.want || c.want == http.StatusOK && string(b) != fmt.Sprint(c.parts*len(c.part)) {
					t.Errorf("%s %d %q after %s, want %d", resp.Proto, resp.StatusCode, b, time.Since(start), c.want)
				}
				if c.want != http.StatusOK && time.Since(start) > 10*limit {
					t.Errorf("cut off only after %s", time.Since(start))
				}
			})
		}
	}
}

// In a stream both ways, a gRPC call for example, the client may be silent
// for as long as it likes once the server has answered.
func TestSilentClientOfAStream(t *testing.T) {
	const limit = 200 * time.Millisecond
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).Flush()
		_, _ = io.Copy(flushWriter{w}, r.Body)
	}))
	up.Config.Protocols = new(http.Protocols)
	up.Config.Protocols.SetUnencryptedHTTP2(true)
	up.Start()
	defer up.Close()
	rt := mustRouter(t, RouterOptions{Routes: []config.Route{{Host: "*", PathPrefix: "/", Upstream: up.URL, H2C: true}}})
	front := httptest.NewUnstartedServer(limitBodies(NewEngine(Settings{Budget: time.Second}, quietLog()).Handler(rt), limit, 1<<10))
	front.Config.ReadTimeout = limit
	front.EnableHTTP2 = true
	front.StartTLS()
	defer front.Close()
	var pw *io.PipeWriter
	var resp *http.Response
	for try := 1; ; try++ { // a busy machine may not get through the handshake within the limit
		var pr *io.PipeReader
		var err error
		pr, pw = io.Pipe() // the client closes it if it fails
		if resp, err = front.Client().Post(front.URL, "application/grpc", pr); err == nil {
			break
		}
		if try == 5 {
			t.Fatal(err)
		}
	}
	defer func() { _ = resp.Body.Close() }()
	for i := range 3 {
		time.Sleep(3 * limit)
		if _, err := io.WriteString(pw, "ping"); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != "ping" {
			t.Fatalf("message %d: %q, %v", i, got, err)
		}
	}
	_ = pw.Close()
	if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) > 0 {
		t.Errorf("end of the stream: %q, %v", rest, err)
	}
}

type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	_ = http.NewResponseController(f.w).Flush()
	return n, err
}

// A client that has its answer cannot keep the connection by not sending the
// body that it announced, for which the server waits a little.
func TestUnsentBodyDoesNotKeepTheConnection(t *testing.T) {
	const limit = 300 * time.Millisecond
	front := httptest.NewUnstartedServer(limitBodies(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/started" {
			_, _ = r.Body.Read(make([]byte, 1))
		}
		w.WriteHeader(http.StatusForbidden)
	}), limit, 1<<10))
	front.Config.ReadTimeout = limit
	front.Start()
	defer front.Close()
	for _, path := range []string{"/", "/started"} {
		conn, err := net.Dial("tcp", front.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nx", path)
		_ = conn.SetReadDeadline(time.Now().Add(10 * limit))
		start := time.Now()
		if b, err := io.ReadAll(conn); err != nil || !strings.HasPrefix(string(b), "HTTP/1.1 403") {
			t.Errorf("%s: the connection is open after %s: %q, %v", path, time.Since(start), b, err)
		}
		_ = conn.Close()
	}
}

// sendHead sends the head of a request and the start of its body, and returns
// what comes back until the server closes the connection, or limit has passed.
func sendHead(t *testing.T, addr, head string, limit time.Duration) (string, time.Duration) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, head)
	start := time.Now()
	_ = conn.SetReadDeadline(start.Add(limit))
	b, _ := io.ReadAll(conn)
	return string(b), time.Since(start)
}

var unsentBodies = map[string]string{
	"length":  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nx",
	"large":   "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10000000\r\n\r\nx",
	"chunked": "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n",
}

// The application may answer before it has the body, as nginx does for a path
// that is not there. In HTTP/1 the answer waits for a read under way, so the
// client could keep the connection by sending nothing more.
func TestEarlyAnswerDoesNotKeepTheConnection(t *testing.T) {
	const limit = 300 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = c.Read(make([]byte, 4096))
				_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno")
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	for name, head := range unsentBodies {
		t.Run(name, func(t *testing.T) {
			h := NewEngine(Settings{Budget: time.Second}, quietLog()).Handler(mustRouter(t, RouterOptions{DefaultUpstream: "http://" + ln.Addr().String()}))
			front := httptest.NewServer(limitBodies(h, limit, 1<<10))
			defer front.Close()
			got, held := sendHead(t, front.Listener.Addr().String(), head, 20*limit)
			if held > 8*limit || !strings.HasPrefix(got, "HTTP/1.1 404") {
				t.Errorf("the client got %.40q and kept the connection for %s", got, held)
			}
		})
	}
}

// A tarpit has few places, and a limit of its own on the time in one.
func TestUnsentBodyDoesNotKeepAPlaceInTheTarpit(t *testing.T) {
	const limit = 300 * time.Millisecond
	tp := deception.NewTarpit(deception.TarpitOptions{DripInterval: 20 * time.Millisecond, MaxDuration: 200 * time.Millisecond, MaxPerIP: 5, MaxConnections: 5})
	front := httptest.NewServer(limitBodies(NewEngine(Settings{Budget: time.Second}, quietLog()).Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = tp.Serve(w, r, netip.MustParseAddr("203.0.113.9"), 200, nil, []byte("x"))
	})), limit, 1<<10))
	defer front.Close()
	var wg sync.WaitGroup
	for _, head := range unsentBodies {
		wg.Go(func() {
			if _, held := sendHead(t, front.Listener.Addr().String(), head, 20*limit); held > 8*limit {
				t.Errorf("%.80q: held for %s", head, held)
			}
		})
	}
	wg.Wait()
	if n := tp.Stats().Active; n != 0 {
		t.Errorf("%d places are taken", n)
	}
}

// A client that stops is told so, and recorded as told so.
func TestSlowClientIsRecorded(t *testing.T) {
	const limit = 200 * time.Millisecond
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	t.Cleanup(up.Close)
	for name, head := range unsentBodies {
		for _, inspected := range []bool{false, true} {
			for _, source := range []string{"", identity.SourceXForwardedFor} {
				t.Run(fmt.Sprintf("%s/inspected=%t/%s", name, inspected, source), func(t *testing.T) {
					t.Parallel()
					e := NewEngine(Settings{Budget: time.Second, MaxBodyInspect: 1 << 10}, quietLog())
					if inspected {
						e.AddStage(StageFunc{N: "body", Body: true, F: func(context.Context, *RequestContext) (Action, error) { return Action{}, nil }})
					}
					e.SetResolver(func(r *http.Request) identity.Client {
						c := identity.FromRemoteAddr(r.RemoteAddr)
						c.IPSource = source
						return c
					})
					status := make(chan int, 1)
					e.AddObserver(ObserverFunc(func(rc *RequestContext) { status <- rc.Response.Status }))
					front := httptest.NewServer(limitBodies(e.Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL})), limit, 1<<10))
					defer front.Close()
					got, _ := sendHead(t, front.Listener.Addr().String(), head, 20*limit)
					if !strings.HasPrefix(got, "HTTP/1.1 408") {
						t.Errorf("the client got %.40q", got)
					}
					if s := <-status; s != http.StatusRequestTimeout {
						t.Errorf("recorded status %d", s)
					}
				})
			}
		}
	}
}

// In HTTP/1 the limit is a deadline of the connection. It must not cut off a
// response that takes longer, or a client that listens before it goes on.
func TestLongResponseToARequestWithABody(t *testing.T) {
	const limit = 200 * time.Millisecond
	drip := func(w http.ResponseWriter) {
		for range 10 {
			time.Sleep(limit / 2)
			_, _ = io.WriteString(w, "part ")
			_ = http.NewResponseController(w).Flush()
		}
	}
	for name, c := range map[string]struct {
		body   int
		pause  time.Duration // in the middle of the body
		length bool          // the response has a Content-Length, so Bindii does not flush it
		answer func(http.ResponseWriter, *http.Request)
	}{
		"after the body": {body: 1000, answer: func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			drip(w)
		}},
		"after the body, with a length": {body: 1000, length: true, answer: func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			drip(w)
		}},
		"during the body": {body: 1000, pause: limit / 2, answer: func(w http.ResponseWriter, r *http.Request) {
			_ = http.NewResponseController(w).EnableFullDuplex()
			drip(w)
		}},
		"during the body, with a length": {body: 1000, pause: limit / 2, length: true, answer: func(w http.ResponseWriter, r *http.Request) {
			_ = http.NewResponseController(w).EnableFullDuplex()
			drip(w)
		}},
		"client listens first": {body: 2 << 20, pause: 3 * limit, answer: func(w http.ResponseWriter, r *http.Request) {
			_ = http.NewResponseController(w).EnableFullDuplex()
			_ = http.NewResponseController(w).Flush()
			if n, err := io.Copy(io.Discard, r.Body); n == 2<<20 && err == nil {
				drip(w)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if c.length {
					w.Header().Set("Content-Length", "50")
				}
				c.answer(w, r)
			}))
			defer up.Close()
			front := httptest.NewServer(limitBodies(NewEngine(Settings{Budget: time.Second}, quietLog()).Handler(mustRouter(t, RouterOptions{DefaultUpstream: up.URL})), limit, 1<<10))
			defer front.Close()
			conn, err := net.Dial("tcp", front.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			go func() {
				_, _ = fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", c.body)
				_, _ = io.WriteString(conn, strings.Repeat("x", c.body/2))
				time.Sleep(c.pause)
				_, _ = io.WriteString(conn, strings.Repeat("x", c.body/2))
			}()
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(resp.Body); err != nil || string(b) != strings.Repeat("part ", 10) {
				t.Errorf("%d %q, %v", resp.StatusCode, b, err)
			}
		})
	}
}

// The time may be over when a read has just ended, on a busy machine for
// example, and not while one waits. The client is cut off all the same, and
// does not decide when the body is closed.
func TestTimeIsOverBetweenTwoReads(t *testing.T) {
	const limit = 200 * time.Millisecond
	closed := make(chan time.Duration, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.EnableFullDuplex()
		b := &timedBody{body: r.Body, rc: rc, idle: limit, rate: 4000, size: -1, http1: true, waited: 2 * limit}
		defer b.finish()
		if _, err := b.Read(make([]byte, 10)); !errors.Is(err, errSlowClient) {
			t.Errorf("read: %v", err)
		}
		start := time.Now()
		_ = b.Close()
		closed <- time.Since(start)
		w.WriteHeader(http.StatusRequestTimeout)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, &steps{ctx, limit / 4, 100, "x"})
	if resp, err := srv.Client().Do(req); err == nil {
		_ = resp.Body.Close()
	}
	if d := <-closed; d > 5*limit {
		t.Errorf("closing the body took %s", d)
	}
}
