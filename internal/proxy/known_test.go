package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

func TestKnownEndpoints(t *testing.T) {
	e := newKnownEndpoints()
	ask := func(method, target string, status int) bool {
		return e.note(&RequestContext{Request: httptest.NewRequest(method, target, nil)}, status)
	}
	for i, c := range []struct {
		method, target string
		status         int
		want           bool
	}{
		{"POST", "/v1/embeddings", 404, false},
		{"POST", "/v1/embeddings", 401, false}, // to everything, perhaps
		{"POST", "/v1/embeddings", 302, false},
		{"POST", "/v1/embeddings", 503, false},
		{"POST", "/v1/embeddings", 0, false},
		{"POST", "/v1/embeddings", 404, false},
		{"POST", "/v1/embeddings", 400, false}, // before anything has looked at the path
		{"POST", "/v1/embeddings", 413, false},
		{"POST", "/v1/embeddings", 404, false},
		{"POST", "/v1/embeddings", 201, true},
		{"POST", "/v1/embeddings?a=b", 404, true},
		{"GET", "/v1/embeddings", 404, false}, // a page for everything has every GET
		{"GET", "/news", 404, false},
		{"GET", "/news", 304, true}, // the browser has it already
		{"GET", "/news", 404, true},
		{"HEAD", "/users/7", 200, true},
		{"GET", "/users/8", 404, true},
	} {
		if got := ask(c.method, c.target, c.status); got != c.want {
			t.Errorf("%d: %+v: %t", i, c, got)
		}
	}
	if e.note(&RequestContext{Request: httptest.NewRequest("POST", "/v1/embeddings", nil), Route: "shop.example/"}, 404) {
		t.Error("an endpoint of another site")
	}
	name := func(i int) string { return fmt.Sprintf("/%c%c%c%c", 'a'+i%26, 'a'+i/26%26, 'a'+i/676%26, 'a'+i/17576) }
	for i := range maxKnown - 2 {
		ask("GET", name(i), 200)
	}
	if !ask("POST", "/v1/embeddings", 404) {
		t.Error("forgotten too early")
	}
	for i := range 3 * maxKnown {
		ask("GET", name(i+maxKnown), 200)
	}
	if n := len(e.set.cur) + len(e.set.old); n > 2*maxKnown {
		t.Errorf("%d remembered", n)
	}
	if e.forget(); ask("GET", name(4*maxKnown-1), 404) {
		t.Error("nothing is forgotten")
	}
}

// A server for language models answers 404 for a model that it does not have.
// A program whose models are gone was taken for someone who looks for such a
// server, on a site that is one, and its address was challenged for an hour.
func TestMissingModelsAreNoRecon(t *testing.T) {
	models := func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/v1/models":
			_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
		case r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/v1/") || strings.HasPrefix(r.URL.Path, "/v1/completions"):
			w.WriteHeader(http.StatusNotFound)
		case len(b) == 0:
			w.WriteHeader(http.StatusBadRequest)
		case strings.Contains(string(b), "good"):
			_, _ = io.WriteString(w, "app")
		default:
			http.Error(w, `{"error":{"message":"model not found"}}`, http.StatusNotFound)
		}
	}
	nothing := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }
	const program = "OpenAI/Python 1.99.1"
	for name, c := range map[string]struct {
		app     http.HandlerFunc
		paths   []string
		another bool // someone uses it as they should, before
		matches bool
	}{
		"models that are gone":            {models, []string{"/v1/chat/completions", "/v1/embeddings"}, false, false}, // the check for decoys has found one of them
		"others have them":                {models, []string{"/v1/embeddings", "/v1/audio/speech", "/v1/chat/completions"}, true, false},
		"a site that has nothing of that": {nothing, []string{"/v1/completions", "/v1/embeddings"}, false, true},
		"looking for more than there is":  {models, []string{"/v1/completions", "/sse", "/v1/embeddings"}, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up := httptest.NewServer(c.app)
			t.Cleanup(up.Close)
			cfg := scoringConfig(t, up.URL, config.ModeEnforce)
			cfg.Server.TrustedProxies = []string{"127.0.0.1"}
			cfg.Deception.ExcludeIfUpstreamServes = true
			srv, _ := startServer(t, cfg)
			v := &visitors{t: t, srv: srv, c: &http.Client{Timeout: 5 * time.Second}}
			waitFor(t, func() bool {
				_, why := srv.Deception().Svc.Decoys()[0].Disabled()
				return why != "conflict check pending"
			})
			if c.another {
				for _, p := range c.paths {
					_, _ = v.send("203.0.113.4", program, http.MethodPost, p, `{"model":"good"}`, 5*time.Second)
				}
			}
			for range 3 {
				for _, p := range c.paths {
					_, _ = v.send("198.51.100.7", program, http.MethodPost, p, `{"model":"gone"}`, time.Second)
				}
			}
			sent := 3 * len(c.paths)
			if c.another {
				sent += len(c.paths)
			}
			waitFor(t, func() bool { return srv.scen.Engine.Stats().Events >= uint64(sent) }) // #nosec G115 -- a few
			m := srv.scen.Engine.Stats().MatchesByScenario
			if m["bindii/mcp-endpoint-recon"] > 0 != c.matches || m["bindii/decoy-hit"] > 0 {
				t.Errorf("matches: %v", m)
			}
		})
	}
}

// Many applications in the browser read /config.json when they start. If a
// deployment forgets the file, everyone who has the page open asks for it in
// vain, and one such request was enough for six hours in the tarpit, long after
// the file was back.
func TestMissingConfigOfAPage(t *testing.T) {
	var missing atomic.Bool
	v := newVisitors(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config.json" && missing.Load() || strings.HasPrefix(r.URL.Path, "/backup") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, "app")
	})
	const app = "ShopApp/7.2 (Android 16)" // no browser
	missing.Store(true)
	for i := range 3 { // it was never there
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		v.check(ip, firefox, "/", "app")
		_, _ = v.get(ip, firefox, "/config.json", time.Second)
		time.Sleep(100 * time.Millisecond)
		v.check(ip, firefox, "/", "app")
	}
	missing.Store(false)
	v.check("203.0.113.8", app, "/config.json", "app")
	missing.Store(true) // it was
	_, _ = v.get("203.0.113.9", app, "/config.json", time.Second)
	time.Sleep(100 * time.Millisecond)
	v.check("203.0.113.9", app, "/", "app")

	for ip, path := range map[string]string{"198.51.100.1": "/backup.zip", "198.51.100.2": "/.env"} { // nobody but attackers asks for these
		_, _ = v.get(ip, firefox, path, time.Second)
		time.Sleep(100 * time.Millisecond)
		if got, err := v.get(ip, firefox, "/", time.Second); err == nil && got == "app" {
			t.Errorf("%s: not held", path)
		}
	}
}
