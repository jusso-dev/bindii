package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/modeltest"
)

// startApp serves h over HTTP/1.1 and h2c on one address, and over HTTP/2 with
// TLS on another.
func startApp(t *testing.T, h http.Handler) (plain, secure *httptest.Server) {
	t.Helper()
	plain = httptest.NewUnstartedServer(h)
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	plain.Config.Protocols = &p
	plain.Start()
	t.Cleanup(plain.Close)
	secure = httptest.NewUnstartedServer(h)
	secure.EnableHTTP2 = true
	secure.StartTLS()
	t.Cleanup(secure.Close)
	return plain, secure
}

// startBetween starts Bindii in shadow mode with TLS. It reaches the
// application over HTTP/1.1 under /h1 and over h2c under /h2.
func startBetween(t *testing.T, app string) (plain, secure string) {
	t.Helper()
	cfg := deceptionConfig(t, app, config.ModeShadow)
	cfg.Deception.Enabled = false
	cfg.TLS.Enabled, cfg.TLS.Listen = true, "127.0.0.1:0"
	cfg.TLS.Certificates = []config.Certificate{writeCert(t, t.TempDir(), "a", "bindii-test")}
	cfg.Proxy.Routes = []config.Route{{Host: "*", PathPrefix: "/h1", Upstream: app, PreserveHost: true}, {Host: "*", PathPrefix: "/h2", Upstream: app, PreserveHost: true, H2C: true}}
	srv, _ := startServer(t, cfg)
	return "http://" + srv.Addrs()[0].String(), "https://" + srv.Addrs()[1].String()
}

func h2Client(t *testing.T) *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true, DisableCompression: true} // #nosec G402 -- test certificates
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// TestProxyIsTransparentHTTP2 is TestProxyIsTransparent for the other versions
// of HTTP: clients speak HTTP/1.1 and HTTP/2, and so does the application.
func TestProxyIsTransparentHTTP2(t *testing.T) {
	first, end := modeltest.Seeds(t, 300)
	var mu sync.Mutex
	var seen []string
	var answer func(w http.ResponseWriter, read func())
	plain, secure := startApp(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		do := answer
		mu.Unlock()
		do(w, func() {
			body, _ := io.ReadAll(r.Body)
			if c := r.Header["Cookie"]; len(c) > 1 {
				r.Header.Set("Cookie", strings.Join(c, "; ")) // as HTTP/2 does (RFC 9113, 8.2.3)
			}
			mu.Lock()
			seen = describe(fmt.Sprint(r.Method, " ", r.RequestURI, " ", r.Host, " length ", r.ContentLength), r.Header, body, nil,
				"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Connection")
			mu.Unlock()
		})
	}))
	between, betweenTLS := startBetween(t, plain.URL)
	h1, h2 := &http.Client{Transport: &http.Transport{DisableCompression: true, DisableKeepAlives: true}, Timeout: 30 * time.Second, CheckRedirect: h2Client(t).CheckRedirect}, h2Client(t)

	paths := []string{"/", "/a", "//a//b", "/a/../b", "/%2e%2e/x", "/a%2Fb", "/a%20b", "/caf%C3%A9", "/a;v=1/b;x", "/a:b@c", "/pkg.Service/Method"}
	queries := []string{"", "?", "?a=1&a=2&b", "?a=1;b=2", "?q=50%", "?a=b+c%20d", "?x[]=1", "?&&", "?" + strings.Repeat("k=v&", 500)}
	headers := [][2]string{{"Accept", "*/*"}, {"Accept-Encoding", "br, gzip"}, {"Cookie", "a=1; b=2"}, {"Cookie", "c=3"}, {"X-Empty", ""}, {"X-Twice", "1"}, {"X-Twice", "2"}, {"Authorization", "Bearer t"},
		{"Range", "bytes=0-3"}, {"Te", "trailers"}, {"Content-Type", "application/grpc"}, {"Content-Type", "application/json"}, {"Grpc-Timeout", "1S"}, {"X-Long", strings.Repeat("y", 9000)}, {"Priority", "u=1"}, {"X-Bin", "AAEC"}}
	answers := [][2]string{{"Content-Type", "text/html"}, {"Content-Type", "application/grpc"}, {"Set-Cookie", "a=1; Path=/"}, {"Set-Cookie", "b=2"}, {"Location", "/next?x=%zz"}, {"Etag", `"x"`}, {"Vary", "Accept"}, {"Vary", "Origin"},
		{"X-Empty", ""}, {"Server", "app"}, {"Content-Encoding", "gzip"}, {"Cache-Control", "no-store"}, {"Grpc-Status", "0"}, {"Link", "</a>; rel=preload"}, {"X-Long", strings.Repeat("z", 9000)}}
	for seed := first; seed < end; seed++ {
		r := rand.New(rand.NewPCG(uint64(seed), 19)) // #nosec G404 -- repeatable test input
		some := func(from [][2]string, n int) http.Header {
			h := http.Header{}
			for range r.IntN(n) {
				switch kv := from[r.IntN(len(from))]; kv[0] {
				case "X-Twice", "Set-Cookie", "Vary", "Link", "Cookie":
					h.Add(kv[0], kv[1])
				default:
					h.Set(kv[0], kv[1])
				}
			}
			return h
		}
		data := func() []byte {
			raw := make([]byte, []int{0, 1, 10, 5000, 70000, 200000}[r.IntN(6)])
			for i := range raw {
				raw[i] = byte(r.UintN(256))
			}
			return raw
		}
		method := []string{"GET", "GET", "HEAD", "POST", "POST", "PUT", "DELETE", "OPTIONS", "PROPFIND"}[r.IntN(9)]
		client2, app2 := r.IntN(2), r.IntN(2) // 1 for HTTP/2
		path := []string{"/h1", "/h2"}[app2] + paths[r.IntN(len(paths))] + queries[r.IntN(len(queries))]
		host := []string{"app.example.com", "app.example.com:8080"}[r.IntN(2)]
		reqHeader := some(headers, 7)
		reqHeader.Set("User-Agent", "x/1")
		var body []byte
		sized := r.IntN(2) == 0
		if method == "POST" || method == "PUT" || r.IntN(6) == 0 {
			body = data()
		}

		status, early := []int{200, 200, 201, 204, 206, 301, 304, 400, 404, 418, 500, 503, 599}[r.IntN(13)], r.IntN(8) == 0
		respHeader, respBody, withLength := some(answers, 7), data(), r.IntN(2) == 0
		if status == 204 || status == 304 {
			respBody = nil
		}
		respHeader["Date"] = nil
		if len(respHeader["Content-Type"]) == 0 {
			respHeader["Content-Type"] = nil // or the server guesses one
		}
		trailers := http.Header{}
		if !withLength && len(respBody) > 0 && method != "HEAD" && r.IntN(2) == 0 {
			trailers.Set("Grpc-Status", "13")
			trailers.Add("X-Sum", "1")
			trailers.Add("X-Sum", "2")
		}
		// Over HTTP/1.1, Go's server drops a body that the application has not
		// read when it answers, and over HTTP/2 its client stops sending one
		// after a status above 299, and the answer to HEAD ends the exchange.
		declared, readFirst := r.IntN(2) == 0, client2+app2 < 2 || status > 299 || method == http.MethodHead || r.IntN(2) == 0
		pieces := 1 + r.IntN(4)
		mu.Lock()
		answer = func(w http.ResponseWriter, read func()) {
			if readFirst {
				read()
			} else {
				defer read()
			}
			if early {
				w.Header().Set("Link", "</s.css>; rel=preload")
				w.WriteHeader(http.StatusEarlyHints)
				w.Header().Del("Link")
			}
			for k, v := range respHeader {
				w.Header()[k] = v
			}
			if withLength && status != 204 && status != 304 {
				w.Header().Set("Content-Length", fmt.Sprint(len(respBody)))
			}
			if declared {
				for k := range trailers {
					w.Header().Add("Trailer", k)
				}
			}
			w.WriteHeader(status)
			rc := http.NewResponseController(w)
			if !withLength {
				_ = rc.Flush()
			}
			for i := range pieces {
				_, _ = w.Write(respBody[i*len(respBody)/pieces : (i+1)*len(respBody)/pieces])
				_ = rc.Flush()
			}
			for k, v := range trailers {
				if !declared {
					k = http.TrailerPrefix + k
				}
				w.Header()[k] = v
			}
		}
		mu.Unlock()

		send := func(c *http.Client, base string) (request, response []string) {
			t.Helper()
			var hints []string
			req, err := http.NewRequest(method, base, nil)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(base + path)
			if err != nil {
				t.Fatal(err)
			}
			req.URL, req.Host, req.Header = u, host, reqHeader.Clone()
			if len(body) > 0 {
				req.Body, req.ContentLength = io.NopCloser(strings.NewReader(string(body))), int64(len(body))
				if !sized {
					req.ContentLength = -1
				}
			}
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
				hints = append(hints, fmt.Sprint("hint ", code, " ", h["Link"]))
				return nil
			}}))
			mu.Lock()
			seen = nil
			mu.Unlock()
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("seed %d: %s %.200s: %v", seed, method, path, err)
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("seed %d: %s %.200s: reading the answer: %v", seed, method, path, err)
			}
			length := fmt.Sprint(" length ", resp.ContentLength)
			if method != http.MethodHead && len(got) == 0 {
				length = "" // which may go without saying
				resp.Header.Del("Content-Length")
			}
			if status == http.StatusNotModified {
				resp.Header.Del("Content-Type") // there is no content
			}
			response = append(describe(fmt.Sprint("status ", resp.StatusCode, length), resp.Header, got, resp.Trailer, "Date", "Connection"), hints...)
			for wait := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
				mu.Lock()
				request = seen
				mu.Unlock()
				if request != nil {
					return request, response
				}
				if time.Now().After(wait) {
					t.Fatalf("seed %d: %s %.200s did not reach the application: %q", seed, method, path, response)
				}
			}
		}
		client, version, direct, via := h1, "HTTP/1.1", plain.URL, between
		if client2 == 1 {
			client, version, direct, via = h2, "HTTP/2", secure.URL, betweenTLS
		}
		saw, got := send(client, direct)
		saw2, got2 := send(client, via)
		what := fmt.Sprintf("%s client, %s %.100s, %d bytes (length sent %v), answer %d with %d bytes (length sent %v), read first %v", version, method, path, len(body), sized, status, len(respBody), withLength, readFirst)
		if d := diffLines(saw, saw2); d != "" {
			t.Errorf("seed %d: the application sees another request through Bindii:\n%s\n%s", seed, d, what)
		}
		if d := diffLines(got, got2); d != "" {
			t.Errorf("seed %d: the client sees another response through Bindii:\n%s\n%s", seed, d, what)
		}
		if t.Failed() && seed > first+40 {
			return
		}
	}
}

// In a gRPC call both sides send as they like. What one has sent must arrive
// before it sends more, or a call that waits for an answer hangs.
func TestBidirectionalStream(t *testing.T) {
	app, _ := startApp(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		rc := http.NewResponseController(w)
		_ = rc.Flush()
		buf := make([]byte, 100)
		for {
			n, err := r.Body.Read(buf)
			_, _ = w.Write(buf[:n])
			_ = rc.Flush()
			if err != nil {
				break
			}
		}
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
	}))
	_, between := startBetween(t, app.URL)
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodPost, between+"/h2/chat.Chat/Talk", pr)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	resp, err := h2Client(t).Do(req)
	if err != nil {
		t.Fatalf("no answer before the first message: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	for i := range 5 {
		msg := fmt.Sprintf("message %d", i)
		if _, err := io.WriteString(pw, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != msg {
			t.Fatalf("got %q, %v; want %q", got, err, msg)
		}
	}
	_ = pw.Close()
	if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) > 0 || resp.Trailer.Get("Grpc-Status") != "0" {
		t.Fatalf("end of the call: %q, %v, trailers %v", rest, err, resp.Trailer)
	}
}
