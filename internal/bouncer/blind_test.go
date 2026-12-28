package bouncer

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// If the proxy does not say who the client is, or is not allowed to, its own address
// is checked for everybody. Nobody is ever denied then, and somebody has to say so.
func TestChecksOfTheProxyItselfAreReported(t *testing.T) {
	for name, c := range map[string]struct {
		peer, header string
		status       int
		want         string
	}{
		"as it should be":                    {"127.0.0.1:5000", "203.0.113.7", 403, ""},
		"no header":                          {"127.0.0.1:5000", "", 200, "sends no"},
		"a container that is not listed":     {"172.18.0.5:5000", "203.0.113.7", 200, "--trusted-proxies"},
		"somebody who asks without a header": {"172.18.0.5:5000", "", 200, ""},
	} {
		m := client.NewMatcher()
		m.Snapshot([]client.Decision{d(1, "ip", "203.0.113.7", "block", time.Hour)})
		var log bytes.Buffer
		h := &CheckHandler{Matcher: m, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, Headers: DefaultHeaders, Log: slog.New(slog.NewTextHandler(&log, nil))}
		for range 3 {
			r := httptest.NewRequest("GET", "/check", nil)
			r.RemoteAddr = c.peer
			if c.header != "" {
				r.Header.Set("X-Forwarded-For", c.header)
			}
			w := httptest.NewRecorder()
			if h.ServeHTTP(w, r); w.Code != c.status {
				t.Errorf("%s: status %d, want %d", name, w.Code, c.status)
			}
		}
		lines := strings.Count(log.String(), "\n")
		if c.want == "" && lines != 0 || c.want != "" && (lines != 1 || !strings.Contains(log.String(), c.want)) {
			t.Errorf("%s: logged %q, want one line with %q", name, log.String(), c.want)
		}
	}
}
