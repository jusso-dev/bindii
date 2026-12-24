package middleware

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func embed(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	b, err := New(Options{Logger: quiet(), UpstreamIsLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close(context.Background()) })
	srv := httptest.NewServer(b.Handler(h))
	t.Cleanup(srv.Close)
	return srv
}

// A wrapped handler must get the request that the server would have given it,
// in every field. In particular GetBody must stay nil: an application that
// replaces the body and sends the request on would have the original sent
// when the transport retries.
func TestHandlerSeesTheServersRequest(t *testing.T) {
	var got []string
	record := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = nil
		v := reflect.ValueOf(*r)
		for i := range v.NumField() {
			f := v.Type().Field(i)
			switch {
			case !f.IsExported() || f.Name == "RemoteAddr":
			case f.Name == "Body":
				b, err := io.ReadAll(r.Body)
				got = append(got, fmt.Sprintf("Body: %d %.20q %v", len(b), b, err))
			case f.Type.Kind() == reflect.Func:
				got = append(got, fmt.Sprintf("%s set: %v", f.Name, !v.Field(i).IsNil()))
			default:
				got = append(got, fmt.Sprintf("%s: %+v", f.Name, v.Field(i).Interface()))
			}
		}
	})
	plain := httptest.NewServer(record)
	defer plain.Close()
	wrapped := embed(t, record)
	for _, request := range []string{
		"GET /a/../b?q=50%;x HTTP/1.1\r\nHost: app\r\nCookie: a=1\r\nCookie: b=2\r\nConnection: close\r\n\r\n",
		"POST /x HTTP/1.1\r\nHost: app\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
		"POST /x HTTP/1.1\r\nHost: app\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		"PUT /x HTTP/1.1\r\nHost: app\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n",
		"POST /x HTTP/1.1\r\nHost: app\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n" + strings.Repeat("y", 100000),
		"POST /form HTTP/1.1\r\nHost: app\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\nConnection: close\r\n\r\na=1&b=2",
	} {
		var seen [2][]string
		for i, srv := range []*httptest.Server{plain, wrapped} {
			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(conn, request)
			if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			seen[i] = got
		}
		for i := range seen[0] {
			if seen[0][i] != seen[1][i] {
				t.Errorf("%.40q\nwithout: %s\nwith:    %s", request, seen[0][i], seen[1][i])
			}
		}
	}
}

// An application that takes something out of a body before it sends the
// request on must be able to rely on it, also when a connection breaks.
func TestReplacedBodyIsWhatIsSent(t *testing.T) {
	var sent []string
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		for range 2 { // as http.Transport does when it retries
			b, _ := io.ReadAll(r.Body)
			sent = append(sent, string(b))
			if r.GetBody == nil {
				break
			}
			r.Body, _ = r.GetBody()
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	srv := embed(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(bytes.ReplaceAll(b, []byte("4111"), []byte("****"))))
		_, _ = upstream.RoundTrip(r)
	}))
	resp, err := http.Post(srv.URL, "text/plain", strings.NewReader("card=4111"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(sent) != 1 || sent[0] != "card=****" {
		t.Fatalf("sent %q", sent)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A client that stops in the middle of a body must not hold up the answer of
// a handler that has given up on it.
func TestStalledUploadDoesNotDelayTheAnswer(t *testing.T) {
	discard := func(r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }
	for name, h := range map[string]http.Handler{
		"timeout": http.TimeoutHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { discard(r) }), 50*time.Millisecond, "too slow"),
		"early": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			go discard(r)
			time.Sleep(50 * time.Millisecond) // until it waits for the client
			w.Header().Set("Connection", "close")
			_, _ = io.WriteString(w, "no space left")
		}),
	} {
		srv := embed(t, h)
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 1000000\r\n\r\n%s", strings.Repeat("x", 200000))
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second)) // it would wait for ever
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: no answer: %v", name, err)
		}
		if b, err := io.ReadAll(resp.Body); err != nil || len(b) == 0 {
			t.Errorf("%s: %q %v", name, b, err)
		}
		_ = conn.Close()
	}
}
