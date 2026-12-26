package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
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
	pr, pw := io.Pipe()
	resp, err := front.Client().Post(front.URL, "application/grpc", pr)
	if err != nil {
		t.Fatal(err)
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
