package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// A client may wait for "100 Continue" before it sends a body. net/http sends
// that when the body is first read, and does not expect the handler to send
// another informational response meanwhile: the two would mix on the wire.
// The race detector sees it.
func TestInformationalResponsesDoNotMix(t *testing.T) {
	t.Parallel()
	for _, h2c := range []bool{false, true} {
		for _, bodyFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("h2c=%t/bodyFirst=%t", h2c, bodyFirst), func(t *testing.T) {
				t.Parallel()
				hinted := make(chan struct{})
				up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					time.Sleep(1200 * time.Millisecond) // longer than Bindii waits for this server's own 100
					w.Header().Set("Link", "</s.css>; rel=preload")
					w.WriteHeader(http.StatusEarlyHints)
					close(hinted)
					b, _ := io.ReadAll(r.Body)
					_, _ = w.Write(b)
				}))
				up.Config.Protocols = new(http.Protocols)
				up.Config.Protocols.SetHTTP1(true)
				up.Config.Protocols.SetUnencryptedHTTP2(true)
				up.Start()
				defer up.Close()
				rt := mustRouter(t, RouterOptions{Routes: []config.Route{{Host: "*", PathPrefix: "/", Upstream: up.URL, H2C: h2c}}})
				front := httptest.NewServer(limitBodies(NewEngine(Settings{Budget: time.Second}, quietLog()).Handler(rt), 5*time.Second, 1<<10))
				defer front.Close()
				c, err := net.Dial("tcp", front.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.WriteString(c, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
				br := bufio.NewReader(c)
				var codes []int
				for {
					res, err := http.ReadResponse(br, nil)
					if err != nil {
						t.Fatalf("after %v: %v", codes, err)
					}
					codes = append(codes, res.StatusCode)
					if res.StatusCode == http.StatusContinue {
						if !bodyFirst {
							<-hinted
							time.Sleep(50 * time.Millisecond)
						}
						_, _ = io.WriteString(c, "hello")
					}
					if res.StatusCode >= 200 {
						if b, _ := io.ReadAll(res.Body); string(b) != "hello" {
							t.Errorf("body %q", b)
						}
						break
					}
				}
				n, want := 0, []int{100, 200} // a hint that has to wait is left out
				if bodyFirst {
					want = []int{100, 103, 200}
				}
				codes = slices.DeleteFunc(codes, func(c int) bool { // the application's own, which came too late
					n++
					return c == http.StatusContinue && n > 1
				})
				if !slices.Equal(codes, want) {
					t.Errorf("responses %v, want %v", codes, want)
				}
			})
		}
	}
}
