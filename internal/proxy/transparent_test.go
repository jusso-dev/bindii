package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/modeltest"
)

// describe renders what one side saw, one fact a line.
func describe(first string, h http.Header, body []byte, trailer http.Header, skip ...string) []string {
	out := []string{first, fmt.Sprintf("body %d %x", len(body), body[:min(len(body), 40)])}
	for k, v := range h {
		if !slices.Contains(skip, k) {
			out = append(out, fmt.Sprintf("%s: %q", k, v))
		}
	}
	for k, v := range trailer {
		out = append(out, fmt.Sprintf("trailer %s: %q", k, v))
	}
	slices.Sort(out)
	return out
}

func diffLines(a, b []string) string {
	var out []string
	for _, l := range a {
		if !slices.Contains(b, l) {
			out = append(out, "- "+l)
		}
	}
	for _, l := range b {
		if !slices.Contains(a, l) {
			out = append(out, "+ "+l)
		}
	}
	return strings.Join(out, "\n")
}

// TestProxyIsTransparent sends random requests to an application directly and
// through Bindii in shadow mode. The application must see the same request,
// but for the headers a proxy adds, and the client the same response, but for
// what any HTTP/1.1 intermediary may do: reason phrases are not kept, one
// User-Agent and TE header is, characters that must be escaped in a path are,
// "Content-Length: 0" goes without saying, and trailers of requests are
// dropped.
func TestProxyIsTransparent(t *testing.T) {
	first, end := modeltest.Seeds(t, 300)
	var mu sync.Mutex
	var seen []string
	var response string // what the application answers, as it is on the wire
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Length") == "0" {
			r.Header.Del("Content-Length")
		}
		mu.Lock()
		seen = describe(r.Method+" "+r.RequestURI+" "+r.Host, r.Header, body, nil, "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Connection")
		answer := response
		mu.Unlock()
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = brw.WriteString(answer)
		_ = brw.Flush()
		_ = conn.Close()
	}))
	up.Start()
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	cfg.Deception.Enabled = false
	cfg.Proxy.Routes = []config.Route{{Host: "*", PathPrefix: "/", Upstream: up.URL, PreserveHost: true}}
	srv, _ := startServer(t, cfg)

	send := func(addr, request, method string) (request1, answer []string) {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		mu.Lock()
		seen = nil
		mu.Unlock()
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		for {
			resp, err := http.ReadResponse(br, &http.Request{Method: method})
			if err != nil {
				t.Fatalf("%v\n%q", err, request[:min(len(request), 600)])
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("reading the body: %v", err)
			}
			if len(body) == 0 && resp.Header.Get("Content-Length") == "0" {
				resp.Header.Del("Content-Length") // or an empty chunked body
			}
			if resp.StatusCode == http.StatusNotModified {
				resp.Header.Del("Content-Type") // there is no content
			}
			if method == http.MethodHead {
				resp.Trailer = nil
				resp.Header.Del("Trailer")
			}
			answer = append(answer, describe(fmt.Sprint("status ", resp.StatusCode), resp.Header, body, resp.Trailer, "Connection", "Date")...)
			if resp.StatusCode >= 200 {
				break
			}
		}
		mu.Lock()
		defer mu.Unlock()
		return seen, answer
	}

	paths := []string{"/", "/a", "//a//b", "/a/../b", "/a/./b/", "/%2e%2e/x", "/a%2Fb", "/a%20b", "/caf%C3%A9", "/a;v=1/b;x", "/a+b", "/a:b@c", "/~x/*/(y)", "/a%3Fb", "/a%00b", "/[x]"}
	queries := []string{"", "?", "?a=1", "?a=1&a=2&b", "?a=1;b=2", "?q=50%", "?q=%zz&ok=1", "?a=b+c%20d", "?x[]=1&x[]=2", "?&&", "?=", "?a=%26&b=%3D", "?u=http://x/?y=1", "?q=caf\u00e9", "?" + strings.Repeat("k=v&", 500)}
	headers := []string{"Accept: */*", "Accept-Encoding: br, gzip", "accept-language: en-AU", "Cookie: a=1; b=2", "Cookie: c=3", "X-Empty:", "X-Twice: 1", "X-Twice: 2",
		"x_under: 1", "Authorization: Bearer t", "If-None-Match: \"x\"", "Range: bytes=0-3", "Origin: null", "X-Request-Id: abc", "Content-Type: application/json", "X-Long: " + strings.Repeat("y", 9000), "Via: 1.1 other", "Cache-Control: no-cache", "Upgrade-Insecure-Requests: 1", "X-Real-Time: 1", "Priority: u=1"}
	answers := []string{"Content-Type: text/html", "Content-Type: ", "Set-Cookie: a=1; Path=/", "Set-Cookie: b=2", "Location: /next?x=%zz", "ETag: \"x\"", "Vary: Accept", "Vary: Origin", "X-Empty:", "Server: app", "WWW-Authenticate: Basic", "WWW-Authenticate: Bearer",
		"Content-Encoding: gzip", "Cache-Control: no-store", "X-Accel-Buffering: no", "Link: </a>; rel=preload", "Content-Disposition: attachment; filename=\"a;b\"", "Via: 1.1 inner", "Last-Modified: Thu, 24 Dec 2026 00:00:00 GMT"}
	for seed := first; seed < end; seed++ {
		r := rand.New(rand.NewPCG(uint64(seed), 9)) // #nosec G404 -- repeatable test input
		some := func(from []string, n int) string {
			var b strings.Builder
			for range r.IntN(n) {
				b.WriteString(from[r.IntN(len(from))] + "\r\n")
			}
			return b.String()
		}
		body := func() (head, data string) {
			raw := make([]byte, []int{0, 1, 10, 5000, 70000, 200000}[r.IntN(6)])
			for i := range raw {
				raw[i] = byte(r.UintN(256))
			}
			if r.IntN(2) == 0 {
				return fmt.Sprintf("Content-Length: %d\r\n", len(raw)), string(raw)
			}
			var b bytes.Buffer
			for len(raw) > 0 {
				n := min(1+r.IntN(40000), len(raw))
				fmt.Fprintf(&b, "%x\r\n%s\r\n", n, raw[:n])
				raw = raw[n:]
			}
			head = "Transfer-Encoding: chunked\r\n"
			b.WriteString("0\r\n")
			if r.IntN(2) == 0 {
				head += "Trailer: X-Sum\r\n"
				b.WriteString("X-Sum: 7\r\n")
			}
			b.WriteString("\r\n")
			return head, b.String()
		}
		method := []string{"GET", "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND", "BREW"}[r.IntN(10)]
		head, data := "", ""
		if method == "POST" || method == "PUT" || method == "PATCH" || r.IntN(6) == 0 {
			head, data = body()
		}
		request := fmt.Sprintf("%s %s%s HTTP/1.1\r\nHost: %s\r\n%s%s\r\n%s", method, paths[r.IntN(len(paths))], queries[r.IntN(len(queries))],
			[]string{"app.example.com", "APP.example.com:8080", "127.0.0.1"}[r.IntN(3)], some(headers, 8)+[]string{"", "User-Agent: x/1\r\n"}[r.IntN(2)]+[]string{"", "TE: trailers\r\n"}[r.IntN(2)], head, data)

		status := []string{"200 OK", "200 Fine", "201 Created", "204 No Content", "206 Partial Content", "301 Moved", "304 Not Modified", "400 Bad Request", "404 Not Found", "418 Teapot", "500 Oops", "503 Later", "599 Odd"}[r.IntN(13)]
		rhead, rdata := body()
		if status[:3] == "204" || status[:3] == "304" {
			rhead, rdata = "", ""
		} else if method == "HEAD" {
			rdata = ""
		}
		mu.Lock()
		// The application closes the connection after each answer and says so.
		// If it did not, Bindii could pick the connection for the next request
		// as it closes, and answer a DELETE, which Go does not repeat, with 502.
		response = "HTTP/1.1 " + status + "\r\nConnection: close\r\n" + some(answers, 7) + rhead + "\r\n" + rdata
		if r.IntN(10) == 0 {
			response = "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n" + response
		}
		mu.Unlock()

		saw, got := send(up.Listener.Addr().String(), request, method)
		saw2, got2 := send(srv.Addrs()[0].String(), request, method)
		if d := diffLines(saw, saw2); d != "" {
			t.Errorf("seed %d: the application sees another request through Bindii:\n%s\n%q", seed, d, request[:min(len(request), 300)])
		}
		if d := diffLines(got, got2); d != "" {
			t.Errorf("seed %d: the client sees another response through Bindii:\n%s\n%q", seed, d, response[:min(len(response), 300)])
		}
	}
}

// Trailers of requests must not reach an upstream: passed on, they let one
// client crash Bindii (the server writes the map the transport reads) and end
// the HTTP/2 connection it shares with other clients. Run with -race.
func TestRequestTrailersAreDropped(t *testing.T) {
	var got atomic.Int64
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/early" {
			w.WriteHeader(http.StatusUnauthorized) // without reading the body
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		got.Add(int64(len(r.Trailer)))
	}))
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	up.Config.Protocols = &p
	up.Start()
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	cfg.Deception.Enabled = false
	cfg.Proxy.Routes = []config.Route{{Host: "*", PathPrefix: "/", Upstream: up.URL, H2C: true}}
	srv, _ := startServer(t, cfg)
	addr := srv.Addrs()[0].String()

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 40 {
				conn, err := net.Dial("tcp", addr)
				if err != nil {
					t.Error(err)
					return
				}
				path := []string{"/early", "/"}[i%2]
				_, _ = io.WriteString(conn, "POST "+path+" HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n1\r\nx\r\n0\r\nX-Sum: 7\r\nX-Forwarded-For: 10.0.0.1\r\n\r\n")
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil || resp.StatusCode == http.StatusBadGateway {
					t.Errorf("%s: %v %+v", path, err, resp)
				}
				_ = conn.Close()
			}
		}()
	}
	wg.Wait()
	if n := got.Load(); n != 0 {
		t.Errorf("the application got %d trailers", n)
	}
}

// nginx speaks HTTP/1.0 to Bindii unless it is told otherwise. An application
// has early hints for HTTP/1.1, which is what Bindii speaks, but HTTP/1.0 has
// no informational responses: nginx took the hint for the whole answer, and
// gave the visitor a 502.
func TestNoHintsForHTTP10(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Link", "</a.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		_, _ = io.WriteString(w, "app")
	}))
	defer up.Close()
	srv, _ := startServer(t, scoringConfig(t, up.URL, config.ModeEnforce))
	for req, hints := range map[string]int{
		"GET / HTTP/1.0\r\nHost: a.example\r\n\r\n":                                              0,
		"POST / HTTP/1.0\r\nHost: a.example\r\nContent-Length: 2\r\n\r\nab":                      0,
		"GET / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n":                         1,
		"POST / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\nContent-Length: 2\r\n\r\nab": 1,
	} {
		c, err := net.Dial("tcp", srv.Addrs()[0].String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(c, req)
		b, err := io.ReadAll(c)
		_ = c.Close()
		got := string(b)
		if n := strings.Count(got, " 103 "); err != nil || n != hints || !strings.Contains(got, " 200 OK\r\n") || !strings.HasSuffix(got, "app") {
			t.Errorf("%q: %d hints, %q, %v", req, n, got, err)
		}
	}
}

// A load balancer has to be the first to give up a connection. How long it
// takes depends on the load balancer.
func TestIdleTimeoutIsConfigured(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app") }))
	defer up.Close()
	if d := config.Defaults().Server.IdleTimeout.D(); d != 2*time.Minute {
		t.Errorf("%s by default", d)
	}
	cfg := scoringConfig(t, up.URL, config.ModeEnforce)
	cfg.Server.IdleTimeout = config.Duration(time.Second)
	srv, _ := startServer(t, cfg)
	w := dialWire(t, srv.Addrs()[0].String())
	for _, pause := range []time.Duration{0, 300 * time.Millisecond} {
		time.Sleep(pause)
		if _, body := w.send("GET /", "", ""); body != "app" {
			t.Fatalf("after %s: %q", pause, body)
		}
	}
	start := time.Now()
	_ = w.c.SetReadDeadline(start.Add(20 * time.Second))
	if _, err := w.r.ReadByte(); !errors.Is(err, io.EOF) || time.Since(start) < 900*time.Millisecond {
		t.Errorf("after %s: %v", time.Since(start), err)
	}
}
