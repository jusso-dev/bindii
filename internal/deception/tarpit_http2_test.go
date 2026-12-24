package deception

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// lateWriter reports write deadlines set after the handler returned.
type lateWriter struct {
	http.ResponseWriter
	done atomic.Bool
	late *atomic.Int64
}

func (l *lateWriter) Flush() {}
func (l *lateWriter) SetWriteDeadline(time.Time) error {
	if l.done.Load() {
		l.late.Add(1)
	}
	return nil
}

// Serve registers context.AfterFunc(ctx, SetWriteDeadline) and does not wait
// for it: when the client goes away or max_duration passes, the function can
// run after Serve, and the handler, have returned.
func TestTarpitLeavesWriterAfterReturn(t *testing.T) {
	tp := NewTarpit(TarpitOptions{DripInterval: time.Second, MaxConnections: 1000, MaxPerIP: 1000})
	ip := netip.MustParseAddr("192.0.2.1")
	var late atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 4*runtime.GOMAXPROCS(0); g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				ctx, cancel := context.WithCancel(context.Background())
				r := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
				w := &lateWriter{ResponseWriter: httptest.NewRecorder(), late: &late}
				go cancel()
				_ = tp.Serve(w, r, ip, http.StatusOK, nil, []byte("x"))
				w.done.Store(true)
			}
		}()
	}
	wg.Wait()
	time.Sleep(100 * time.Millisecond)
	if n := late.Load(); n > 0 {
		t.Fatalf("SetWriteDeadline called %d times after Serve returned", n)
	}
}

// Over HTTP/2 that late call dereferences a nil pointer in its own
// goroutine, which nothing recovers: the process dies.
func TestTarpitSurvivesHTTP2Resets(t *testing.T) {
	if os.Getenv("BINDII_TEST_TARPIT_CHILD") == "1" {
		tarpitResetLoop(3 * time.Second)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTarpitSurvivesHTTP2Resets$", "-test.count=1") // #nosec G204 -- this test binary
	cmd.Env = append(os.Environ(), "BINDII_TEST_TARPIT_CHILD=1")
	start := time.Now()
	out, err := cmd.CombinedOutput()
	if err != nil {
		s := string(out)
		if i := strings.Index(s, "panic:"); i >= 0 {
			s = s[i:]
		}
		t.Fatalf("server process died after %s: %v\n%.1500s", time.Since(start).Round(time.Millisecond), err, s)
	}
}

// tarpitResetLoop serves tarpit responses over HTTP/2 to clients that
// cancel each request as soon as the headers arrive.
func tarpitResetLoop(d time.Duration) {
	tp := NewTarpit(TarpitOptions{DripInterval: time.Second, MaxConnections: 500, MaxPerIP: 5})
	var n atomic.Uint32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Rotating addresses, within the default limits.
		v := n.Add(1)
		ip := netip.AddrFrom4([4]byte{10, byte(v >> 16), byte(v >> 8), byte(v)})
		_ = tp.Serve(w, r, ip, http.StatusOK, nil, []byte("x"))
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	end := time.Now().Add(d)
	var wg sync.WaitGroup
	for g := 0; g < 64; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- test
			for time.Now().Before(end) {
				ctx, cancel := context.WithCancel(context.Background())
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
				resp, err := c.Do(req)
				cancel()
				if err == nil {
					_ = resp.Body.Close()
				}
			}
		}()
	}
	wg.Wait()
}
