package middleware

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/proxy"
)

// An application often answers 500 when the client goes away, because what
// it was waiting for is cancelled. That is recorded as no response, but only
// if the client cannot have seen it: over HTTP/1.1 a client can stop sending,
// which looks the same, and still read the error it asked for.
func TestAnswerToAnAbandonedRequest(t *testing.T) {
	c := DefaultConfig()
	c.Server.TrustedProxies = []string{"127.0.0.1"}
	b, err := New(Options{Config: &c, UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close(context.Background()) }()
	statuses := make(chan int, 10)
	b.Engine().AddObserver(proxy.ObserverFunc(func(rc *proxy.RequestContext) { statuses <- rc.Response.Status }))
	srv := httptest.NewUnstartedServer(b.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/error-first" {
			w.WriteHeader(http.StatusInternalServerError)
			_ = http.NewResponseController(w).Flush()
		}
		<-r.Context().Done()
		if r.URL.Path == "/query" {
			http.Error(w, "query cancelled", http.StatusInternalServerError)
		}
	})))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	recorded := func(name string, want int) {
		t.Helper()
		select {
		case got := <-statuses:
			if got != want {
				t.Errorf("%s: recorded %d, want %d", name, got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s was not recorded", name)
		}
	}
	leave := func(c *http.Client, path string, h http.Header) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		req.Header = h
		if resp, err := c.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}

	h2 := srv.Client()
	leave(h2, "/query", http.Header{})
	recorded("HTTP/2", 0)
	leave(h2, "/nothing", http.Header{})
	recorded("HTTP/2, no answer", 0)
	leave(h2, "/error-first", http.Header{})
	recorded("HTTP/2, left after the answer", http.StatusInternalServerError)

	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2, tr.TLSClientConfig.NextProtos = false, []string{"http/1.1"}
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	h1 := &http.Client{Transport: tr}
	defer h1.CloseIdleConnections()
	leave(h1, "/query", http.Header{"X-Forwarded-For": {"203.0.113.50"}})
	recorded("HTTP/1.1 through a trusted proxy", 0)

	// The client stops sending, and reads on.
	raw, err := tls.Dial("tcp", srv.Listener.Addr().String(), tr.TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(raw, "GET /query HTTP/1.1\r\nHost: app\r\n\r\n")
	time.Sleep(100 * time.Millisecond)
	_ = raw.CloseWrite()
	recorded("HTTP/1.1, half closed", http.StatusInternalServerError)
	_ = raw.NetConn().(*net.TCPConn).CloseWrite()
	if resp, err := http.ReadResponse(bufio.NewReader(raw), nil); err != nil || resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("the half closed client got %v, %v; this test expects it to see the error", resp, err)
	} else if b, _ := io.ReadAll(resp.Body); !strings.Contains(string(b), "query cancelled") {
		t.Errorf("the half closed client read %q", b)
	}
}
