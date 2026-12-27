package middleware_test

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/pkg/middleware"
)

type gzipWriter struct {
	http.ResponseWriter
	to io.Writer
}

func (w gzipWriter) Write(b []byte) (int, error) { return w.to.Write(b) }

// byHand compresses everything, as many applications do with a few lines of
// their own. It does not know that the length changes.
func byHand(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		defer func() { _ = gz.Close() }()
		next.ServeHTTP(gzipWriter{w, gz}, r)
	})
}

// Bindii's own pages arrive whole in an application that compresses them.
func TestOwnPagesInAGzipWrapper(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for action, want := range map[string]string{"challenge": "Checking your browser", "block": "Forbidden"} {
			c := config.Defaults()
			c.Mode, c.State.DataDir = config.ModeEnforce, t.TempDir()
			c.Server.TrustedProxies = []string{"127.0.0.0/8"}
			c.Inspection.Budget = config.Duration(50 * time.Millisecond) // on a busy machine
			c.Scenarios.Budget = config.Duration(50 * time.Millisecond)
			c.Scenarios.Overrides = map[string]config.ScenarioOverride{"bindii/agentic-rapid-enumeration": {Decision: &config.ScenarioDecision{Action: action}}}
			b, err := middleware.New(middleware.Options{Config: &c})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewUnstartedServer(byHand(b.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					w.WriteHeader(http.StatusNotFound)
				}
				_, _ = io.WriteString(w, "<p>from the application")
			}))))
			srv.EnableHTTP2 = h2
			srv.StartTLS()
			cl := srv.Client()
			cl.Transport.(*http.Transport).DisableCompression = true
			cl.Timeout = 10 * time.Second
			get := func(path, ip string) string {
				t.Helper()
				r, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
				r.Header.Set("X-Forwarded-For", ip)
				r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
				res, err := cl.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = res.Body.Close() }()
				zr, err := gzip.NewReader(res.Body)
				if err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				body, err := io.ReadAll(zr)
				if err != nil {
					t.Fatalf("HTTP/2 %t, %s: %d bytes, then %v", h2, path, len(body), err)
				}
				return string(body)
			}
			get("/", "203.0.113.1")
			held := ""
			for i := 0; i < 300 && !strings.Contains(held, want); i++ {
				held = get("/"+string(rune('a'+i%26))+"-page-"+string(rune('a'+i/26)), "203.0.113.2")
				time.Sleep(5 * time.Millisecond)
			}
			if !strings.Contains(held, want) {
				t.Errorf("HTTP/2 %t: no %s, but %.80q", h2, action, held)
			}
			get("/.env", "203.0.113.3") // last: whoever has the same browser is challenged for it
			srv.Close()
			_ = b.Close(context.Background())
		}
	}
}
