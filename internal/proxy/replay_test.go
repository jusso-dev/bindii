package proxy

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

type closeCounter struct {
	io.Reader
	closed int
}

func (c *closeCounter) Close() error { c.closed++; return nil }

// A body can be sent again until something after the inspected prefix has
// been read, and a reader that has been replaced reads nothing more.
func TestBodyCanBeSentAgain(t *testing.T) {
	rest := &closeCounter{Reader: strings.NewReader("rest")}
	s := newBodySource([]byte("prefix-"), rest)
	first := s.current
	buf := make([]byte, 3)
	if n, err := first.Read(buf); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	_ = first.Close() // as the transport does before it asks again
	if rest.closed != 0 {
		t.Fatal("the client's body was closed before it was used")
	}
	second, err := s.again()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := first.Read(buf); n != 0 || !errors.Is(err, http.ErrBodyReadAfterClose) {
		t.Fatalf("the first reader still reads: %d %v", n, err)
	}
	if b, err := io.ReadAll(second); string(b) != "prefix-rest" || err != nil {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := s.again(); !errors.Is(err, errBodyUsed) {
		t.Fatalf("a body that is gone can be sent again: %v", err)
	}
	_ = first.Close() // the proxy closes the one it was given at the end
	if rest.closed == 0 {
		t.Fatal("the client's body in use was not closed")
	}

	// Once the request is over, nothing reads any more.
	s = newBodySource([]byte("prefix"), rest)
	last, _ := s.again()
	s.finish()
	if n, err := last.Read(buf); n != 0 || !errors.Is(err, http.ErrBodyReadAfterClose) {
		t.Fatalf("read after the end: %d %v", n, err)
	}

	// Nothing after the prefix: it can be sent as often as needed.
	s = newBodySource([]byte("all"), io.NopCloser(strings.NewReader("")))
	for range 3 {
		r, err := s.again()
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(r); string(b) != "all" || err != nil {
			t.Fatalf("%q %v", b, err)
		}
	}
}

type roundTrips []func(*http.Request) (*http.Response, error)

func (r *roundTrips) RoundTrip(req *http.Request) (*http.Response, error) {
	f := (*r)[0]
	*r = (*r)[1:]
	return f(req)
}

// Another client's cancellation must not fail a request, unless sending it
// again might do something twice.
func TestRetryAfterAnotherClientsCancellation(t *testing.T) {
	var got []string
	read := func(r *http.Request) {
		var b []byte
		if r.Body != nil {
			b, _ = io.ReadAll(r.Body)
			_ = r.Body.Close()
		}
		got = append(got, string(b))
	}
	canceled := func(r *http.Request) (*http.Response, error) { read(r); return nil, context.Canceled }
	broken := func(r *http.Request) (*http.Response, error) { read(r); return nil, io.ErrUnexpectedEOF }
	closed := func(reused bool, err error) func(*http.Request) (*http.Response, error) {
		return func(r *http.Request) (*http.Response, error) {
			read(r)
			if tr := httptrace.ContextClientTrace(r.Context()); tr != nil && tr.GotConn != nil {
				tr.GotConn(httptrace.GotConnInfo{Reused: reused})
			}
			return nil, err
		}
	}
	fine := func(r *http.Request) (*http.Response, error) { read(r); return &http.Response{StatusCode: 200}, nil }
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name, method, prefix, rest string
		ctx                        context.Context
		steps                      roundTrips
		ok                         bool
		sent                       int
	}{
		{"get", "GET", "", "", context.Background(), roundTrips{canceled, fine}, true, 2},
		{"put", "PUT", "body", "", context.Background(), roundTrips{canceled, fine}, true, 2},
		{"put too large to keep", "PUT", "body", "more", context.Background(), roundTrips{canceled}, false, 1},
		{"post", "POST", "body", "", context.Background(), roundTrips{canceled}, false, 1},
		{"its own client is gone", "GET", "", "", gone, roundTrips{canceled}, false, 1},
		{"the upstream failed", "GET", "", "", context.Background(), roundTrips{broken}, false, 1},
		{"put on a connection that closes", "PUT", "body", "", context.Background(), roundTrips{closed(true, io.EOF), fine}, true, 2},
		{"delete on one that is reset", "DELETE", "", "", context.Background(), roundTrips{closed(true, syscall.ECONNRESET), fine}, true, 2},
		{"put on one that is closed already", "PUT", "body", "", context.Background(), roundTrips{closed(true, net.ErrClosed), fine}, true, 2},
		{"put that breaks a new connection", "PUT", "body", "", context.Background(), roundTrips{closed(false, io.EOF)}, false, 1},
		{"put that takes too long", "PUT", "body", "", context.Background(), roundTrips{closed(true, os.ErrDeadlineExceeded)}, false, 1},
		{"post on a connection that closes", "POST", "body", "", context.Background(), roundTrips{closed(true, io.EOF)}, false, 1},
		{"twice", "GET", "", "", context.Background(), roundTrips{canceled, canceled}, false, 2},
	} {
		got = nil
		r, _ := http.NewRequestWithContext(c.ctx, c.method, "http://a/", http.NoBody)
		if c.prefix != "" {
			src := newBodySource([]byte(c.prefix), io.NopCloser(strings.NewReader(c.rest)))
			r.Body, r.GetBody = src.current, src.again
		}
		resp, err := retryTransport{&c.steps, func() http.RoundTripper { return &c.steps }, quietLog()}.RoundTrip(r)
		if (err == nil) != c.ok || (resp != nil) != c.ok || len(got) != c.sent {
			t.Errorf("%s: %v, sent %d times", c.name, err, len(got))
		}
		for _, b := range got {
			if b != c.prefix+c.rest {
				t.Errorf("%s: sent %q", c.name, b)
			}
		}
	}
}

// A client must not be able to have its POST repeated, with an
// Idempotency-Key or without: the upstream has read it when it drops the
// connection. It still gets the header.
func TestPostIsNotRepeated(t *testing.T) {
	var mu sync.Mutex
	posts, keys := 0, 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Method != http.MethodPost {
			time.Sleep(20 * time.Millisecond) // so that each takes a connection
			return
		}
		mu.Lock()
		posts++
		if r.Header.Get("Idempotency-Key") == "k" && r.Header.Get("X-Idempotency-Key") == "x" {
			keys++
		}
		mu.Unlock()
		panic(http.ErrAbortHandler)
	}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	cfg.Deception.Enabled = false
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	for i, body := range []string{"", "hello"} {
		var wg sync.WaitGroup
		for range 6 { // connections to the upstream that are kept open
			wg.Add(1)
			go func() {
				defer wg.Done()
				if resp, err := http.Get(base); err == nil {
					_ = resp.Body.Close()
				}
			}()
		}
		wg.Wait()
		req, _ := http.NewRequest(http.MethodPost, base+"/pay", strings.NewReader(body))
		req.Header.Set("Idempotency-Key", "k")
		req.Header.Set("X-Idempotency-Key", "x")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		mu.Lock()
		if resp.StatusCode != http.StatusBadGateway || posts != i+1 || keys != i+1 {
			t.Errorf("body %q: status %d, %d posts so far, %d with their keys", body, resp.StatusCode, posts, keys)
		}
		mu.Unlock()
	}
}

// The transport can only send a body again if the proxy tells it how.
func TestProxyOffersTheBodyAgain(t *testing.T) {
	target, _ := url.Parse("http://app/")
	rp := newReverseProxy(target, &http.Transport{}, false, RouterOptions{Log: quietLog()})
	var got []string
	rp.Transport = roundTripper(func(r *http.Request) (*http.Response, error) {
		for range 2 {
			b, _ := io.ReadAll(r.Body)
			got = append(got, string(b))
			if r.GetBody == nil {
				t.Fatal("GetBody is not set")
			}
			r.Body, _ = r.GetBody()
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})
	e := NewEngine(Settings{Budget: time.Minute, MaxBodyInspect: 1024, ErrorThreshold: 5, Window: time.Minute, Cooldown: time.Minute}, quietLog())
	e.SetStages([]Stage{bodyStage{}})
	e.Handler(rp).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "http://app/", strings.NewReader("hello")))
	if len(got) != 2 || got[0] != "hello" || got[1] != "hello" {
		t.Fatalf("sent %q", got)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// bodyStage inspects the body.
type bodyStage struct{}

func (bodyStage) Name() string    { return "body" }
func (bodyStage) NeedsBody() bool { return true }
func (bodyStage) Process(_ context.Context, rc *RequestContext) (Action, error) {
	_, err := rc.InspectBody()
	return Action{}, err
}

type failingBody struct{ err error }

func (f failingBody) Read([]byte) (int, error) { return 0, f.err }
func (failingBody) Close() error               { return nil }

// A client that breaks off its upload looks like an upstream that does. The
// request must not be sent again without the rest of its body.
func TestClientBreakingOffIsNotRetried(t *testing.T) {
	src := newBodySource([]byte("begin"), failingBody{syscall.ECONNRESET})
	sent := 0
	next := roundTripper(func(r *http.Request) (*http.Response, error) {
		sent++
		if tr := httptrace.ContextClientTrace(r.Context()); tr != nil {
			tr.GotConn(httptrace.GotConnInfo{Reused: true})
		}
		_, err := io.ReadAll(r.Body)
		return nil, err
	})
	r, _ := http.NewRequest(http.MethodPut, "http://a/", http.NoBody)
	r.Body, r.GetBody = src.current, src.again
	_, err := retryTransport{next, func() http.RoundTripper { return next }, quietLog()}.RoundTrip(r)
	if !errors.Is(err, syscall.ECONNRESET) || sent != 1 {
		t.Fatalf("%v, sent %d times", err, sent)
	}
}

// Upstreams close idle connections, some without announcing it. A PUT or
// DELETE that arrives just then must not fail, nor be sent more than twice.
func TestUpstreamClosingAConnectionFailsNoIdempotentRequest(t *testing.T) {
	var requests atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		requests.Add(1)
		if r.URL.Path == "/crash" {
			panic(http.ErrAbortHandler)
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		go func() { // about when the next request comes
			for start, d := time.Now(), time.Duration(rand.IntN(400))*time.Microsecond; time.Since(start) < d; {
			}
			_ = c.Close()
		}()
	}))
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	cfg.Deception.Enabled = false
	srv, _ := startServer(t, cfg)
	send := func(method, path string) int {
		req, _ := http.NewRequest(method, "http://"+srv.Addrs()[0].String()+path, strings.NewReader(map[string]string{"PUT": "body"}[method]))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for i := range 400 {
		method := []string{"PUT", "DELETE"}[i%2]
		if code := send(method, "/x"); code != http.StatusOK {
			t.Fatalf("%s %d: status %d", method, i, code)
		}
	}
	// One that the application cannot answer stays the client's problem.
	requests.Store(0)
	if code := send("PUT", "/crash"); code != http.StatusBadGateway || requests.Load() > 2 {
		t.Fatalf("status %d after %d attempts", code, requests.Load())
	}
}
