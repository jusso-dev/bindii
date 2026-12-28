package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/modeltest"
)

// failedPuts keeps the first lines of the log that are about a PUT, which only
// the ordinary clients send.
type failedPuts chan string

func (f failedPuts) Write(line []byte) (int, error) {
	if strings.Contains(string(line), http.MethodPut) {
		select {
		case f <- string(line):
		default:
		}
	}
	return len(line), nil
}

func (f failedPuts) String() string {
	select {
	case line := <-f:
		return line
	default:
		return "nothing logged"
	}
}

// TestHostileClientsHarmNobodyElse mixes clients that break off, send
// trailers, pipeline or never read, with an application that answers early,
// late or not at all, over each protocol an upstream may speak. Others, on
// the same connections to the upstream, must be served throughout. The race
// detector and Go's own checks for concurrent map use do the rest.
func TestHostileClientsHarmNobodyElse(t *testing.T) {
	for _, proto := range []string{"h1", "h2c"} {
		t.Run(proto, func(t *testing.T) {
			up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/early": // without reading the body
					w.WriteHeader(http.StatusUnauthorized)
				case "/early-body":
					_, _ = io.WriteString(w, strings.Repeat("x", 100000))
				case "/half":
					_, _ = io.CopyN(io.Discard, r.Body, 10)
					w.Header().Set("Trailer", "X-Sum")
					_, _ = io.WriteString(w, "half")
					w.Header().Set("X-Sum", "1")
				case "/break":
					w.Header().Set("Content-Length", "1000")
					_, _ = io.WriteString(w, "partial")
					panic(http.ErrAbortHandler)
				case "/hints":
					w.Header().Set("Link", "</a>")
					w.WriteHeader(http.StatusEarlyHints)
					_, _ = io.Copy(w, r.Body)
				default:
					b, _ := io.ReadAll(r.Body)
					_, _ = fmt.Fprintf(w, "%d", len(b))
				}
			}))
			var p http.Protocols
			p.SetHTTP1(proto == "h1")
			p.SetUnencryptedHTTP2(proto == "h2c")
			up.Config.Protocols = &p
			up.Start()
			defer up.Close()
			cfg := deceptionConfig(t, up.URL, config.ModeShadow)
			cfg.Inspection.Budget = config.Duration(5 * time.Second)
			cfg.Proxy.Routes = []config.Route{{Host: "*", PathPrefix: "/", Upstream: up.URL, H2C: proto == "h2c"}}
			// Only what goes wrong for the others is worth reading.
			why := make(failedPuts, 8)
			srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), slog.New(slog.NewJSONHandler(why, &slog.HandlerOptions{Level: slog.LevelWarn})))
			if err == nil {
				err = srv.Start(context.Background())
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = srv.Stop(context.Background()) }()
			addr := srv.Addrs()[0].String()

			put := func(c *http.Client, i int) (ok bool) {
				// Not a POST: see retryTransport.
				req, _ := http.NewRequest(http.MethodPut, "http://"+addr+"/order", strings.NewReader(strings.Repeat("o", i%600*100)))
				resp, err := c.Do(req)
				if err != nil {
					t.Errorf("an ordinary client: %v", err)
					return false
				}
				b, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusOK || string(b) != fmt.Sprint(i%600*100) {
					t.Errorf("an ordinary client got %d %.50q %v; failed upstream: %s", resp.StatusCode, b, err, why)
					return false
				}
				return true
			}
			// The ordinary clients connect first and keep their connections. macOS drops
			// new ones when too many wait to be accepted, as on a busy machine, and
			// Bindii never sees those.
			ordinary := make([]*http.Client, 4)
			for i := range ordinary {
				ordinary[i] = &http.Client{Transport: &http.Transport{}}
				if !put(ordinary[i], i) {
					return
				}
			}

			running, stop := context.WithCancel(context.Background())
			defer stop()
			var hostile, good sync.WaitGroup
			for w := range 12 {
				hostile.Add(1)
				go func() {
					defer hostile.Done()
					r := rand.New(rand.NewPCG(uint64(w), 11)) // #nosec G404 -- repeatable test input
					for running.Err() == nil {
						conn, err := net.Dial("tcp", addr)
						if err != nil {
							time.Sleep(10 * time.Millisecond) // out of ports
							continue
						}
						_ = conn.SetDeadline(time.Now().Add(time.Second))
						for range 1 + r.IntN(3) { // pipelined
							data := strings.Repeat("d", []int{0, 1, 5000, 100000}[r.IntN(4)])
							req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 198.51.100.%d\r\n", []string{"/early", "/early-body", "/half", "/break", "/hints", "/", "/.env"}[r.IntN(7)], w)
							switch r.IntN(3) {
							case 0:
								req += fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(data), data)
							case 1:
								req += "Transfer-Encoding: chunked\r\nTrailer: X-Sum, X-B\r\n\r\n"
								if data != "" {
									req += fmt.Sprintf("%x\r\n%s\r\n", len(data), data)
								}
								req += "0\r\nX-Sum: 7\r\nX-B: 1\r\nX-C: 2\r\n\r\n"
							case 2:
								req += "Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n"
							}
							if r.IntN(3) == 0 {
								req = req[:r.IntN(len(req))] // and gone
							}
							for len(req) > 0 {
								n := min(len(req), 1+r.IntN(40000))
								if _, err := io.WriteString(conn, req[:n]); err != nil {
									break
								}
								req = req[n:]
							}
						}
						if r.IntN(2) == 0 {
							_ = conn.SetReadDeadline(time.Now().Add(time.Duration(r.IntN(20)) * time.Millisecond))
							_, _ = io.CopyN(io.Discard, bufio.NewReader(conn), int64(r.IntN(50000)))
						}
						_ = conn.Close()
					}
				}()
			}
			rounds, start := 60, time.Now()
			if os.Getenv(modeltest.Env) != "" {
				rounds = 2000
			}
			for _, c := range ordinary {
				good.Add(1)
				go func() {
					defer good.Done()
					for i := range rounds {
						if i >= 20 && time.Since(start) > time.Minute || !put(c, i) { // the race detector, on a busy machine
							return
						}
					}
				}()
			}
			good.Wait()
			stop()
			hostile.Wait()
			if st := srv.Engine().Stats(); st.Panics != 0 || st.InspectionErrors != 0 {
				t.Errorf("stats: %+v", st)
			}
		})
	}
}
