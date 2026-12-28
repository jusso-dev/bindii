package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An application that speaks HTTP/3 itself tells browsers so with every response.
// Bindii does not speak it, so browsers would go to the application directly.
func TestNobodyIsSentPastBindii(t *testing.T) {
	for name, c := range map[string]struct {
		say, want string
		trusted   bool // a proxy in front, which may speak HTTP/3
	}{
		"Caddy":                       {`h3=":443"; ma=2592000`, "", false},
		"nginx, with old versions":    {`h3=":8443"; ma=86400, h3-29=":8443"; ma=86400`, "", false},
		"the name of the site":        {`h3="Shop.example:443"`, "", false},
		"a service elsewhere":         {`h2="abcdefgh.onion:443"; ma=86400; persist=1`, `h2="abcdefgh.onion:443"; ma=86400; persist=1`, false},
		"both":                        {`h3=":443"; ma=60, h2="alt.example:443"; ma=60`, `h2="alt.example:443"; ma=60`, false},
		"forget what was said before": {`clear`, `clear`, false},
		"several lines":               {"h2=\"alt.example:443\"\nh3=\":443\"\nh2=\"b.example:443\"", `h2="alt.example:443", h2="b.example:443"`, false},
		"a complete name":             {`h3="shop.example.:443"`, "", false},
		"without quotes":              {`h3=:443`, "", false},
		"nonsense":                    {`,;="`, "", false},
		"behind a proxy":              {`h3=":443"; ma=2592000`, `h3=":443"; ma=2592000`, true},
	} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header()["Alt-Svc"] = strings.Split(c.say, "\n") }))
		cfg := testDefaults()
		cfg.Upstream.URL = up.URL
		cfg.State.DataDir = t.TempDir()
		if c.trusted {
			cfg.Server.TrustedProxies = []string{"192.0.2.0/24"}
		}
		srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "https://shop.example:8443/", nil) // from 192.0.2.1
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if got := w.Header().Get("Alt-Svc"); w.Code != http.StatusOK || got != c.want {
			t.Errorf("%s: %d, Alt-Svc %q, want %q", name, w.Code, got, c.want)
		}
		_ = srv.obs.Close(t.Context())
		up.Close()
	}
}
