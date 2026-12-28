package proxy

import (
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
)

// Behind a load balancer that is not in server.trusted_proxies, all visitors have its
// address. One of them who attacks has the whole site blocked.
func TestUnlistedProxyIsReported(t *testing.T) {
	for name, c := range map[string]struct {
		peer, header string
		want         string
	}{
		"a load balancer":                {"10.0.3.7:4000", "X-Forwarded-For", "server.trusted_proxies"},
		"one that sends the other field": {"[fd00::7]:4000", "Forwarded", "server.trusted_proxies"},
		"on the same machine":            {"127.0.0.1:4000", "X-Forwarded-For", "server.trusted_proxies"},
		"in a shared network":            {"100.64.0.9:4000", "X-Forwarded-For", "server.trusted_proxies"},
		"one that is listed":             {"192.168.1.5:4000", "X-Forwarded-For", ""},
		"listed, with another field":     {"192.168.1.5:4000", "Forwarded", "identity.forwarded_headers"},
		"a visitor who makes it up":      {"203.0.113.9:4000", "X-Forwarded-For", ""},
		"a colleague":                    {"10.0.3.8:4000", "", ""},
	} {
		cfg := testDefaults()
		cfg.Server.TrustedProxies = []string{"192.168.1.0/24"}
		buf := &syncBuf{}
		s, err := NewIdentityServiceWith(&cfg, slog.New(slog.NewTextHandler(buf, nil)), IdentityOptions{Secret: []byte("0123456789abcdef")})
		if err != nil {
			t.Fatal(err)
		}
		resolve := s.Func()
		for range 3 {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = c.peer
			if c.header != "" {
				r.Header.Set(c.header, map[string]string{"X-Forwarded-For": "198.51.100.4", "Forwarded": "for=198.51.100.4"}[c.header])
			}
			resolve(r)
		}
		if n := strings.Count(buf.String(), "level=WARN"); n > 1 || (n == 1) != (c.want != "") || !strings.Contains(buf.String(), c.want) {
			t.Errorf("%s: %d warnings, want one with %q\n%s", name, n, c.want, buf.String())
		}
		_ = s.Close(t.Context())
	}
}
