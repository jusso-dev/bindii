package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// guess sends a password to a form, with the length of the body or without.
func guess(t *testing.T, base, body string, length bool) int {
	t.Helper()
	var r io.Reader = strings.NewReader(body)
	if !length {
		r = struct{ io.Reader }{r}
	}
	req, _ := http.NewRequest(http.MethodPost, base+"/login", r)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// Nobody has to say how long a body is, so leaving that out must not hide what
// is in it.
func TestGuessesWithoutALengthAreSeen(t *testing.T) {
	var reached atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() == nil && r.PostForm.Get("password") != "" {
			reached.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(up.Close)
	for _, length := range []bool{true, false} {
		cfg := scoringConfig(t, up.URL, config.ModeEnforce)
		cfg.Tarpit.DripInterval, cfg.Tarpit.MaxDuration = config.Duration(100*time.Millisecond), config.Duration(100*time.Millisecond)
		srv, _ := startServer(t, cfg)
		base := "http://" + srv.Addrs()[0].String()
		reached.Store(0)
		for i := range 40 {
			guess(t, base, fmt.Sprintf("user=cook&password=%s%d", strings.Repeat("kettle", i%7+1), i), length)
			time.Sleep(5 * time.Millisecond) // for the scenarios to follow
		}
		if n := reached.Load(); n > 25 {
			t.Errorf("with a length %t: %d of 40 guesses reached the application", length, n)
		}
	}
}

// The start of such a body is kept, while all of it goes to the application, and
// nothing waits for it.
func TestBodyWithoutALengthIsKept(t *testing.T) {
	var got atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got.Store(n)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(up.Close)
	srv, _ := startServer(t, scoringConfig(t, up.URL, config.ModeShadow))
	base := "http://" + srv.Addrs()[0].String()
	distinct := func() int {
		s, _ := srv.Scoring().Engine.Store().GetAt(scoring.Key{Kind: scoring.KeyIP, Val: "127.0.0.1"}, time.Now())
		return s.DistinctSigs
	}
	big := bytes.Repeat([]byte("kettle "), 100_000)
	for i := range 3 {
		guess(t, base, fmt.Sprintf("password=%d%d&", i, i*7919+1000)+string(big), false)
		if got.Load() < int64(len(big)) {
			t.Fatalf("the application got %d of %d bytes", got.Load(), len(big))
		}
	}
	waitFor(t, func() bool { return distinct() == 3 })
}

// Visitors are not to blame when the application breaks, whether their browser
// says how long a request is or not.
func TestBrokenApplicationWithoutALength(t *testing.T) {
	var broken atomic.Bool
	var reached atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		reached.Add(1)
		if broken.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(up.Close)
	cfg := scoringConfig(t, up.URL, config.ModeEnforce)
	cfg.Tarpit.DripInterval, cfg.Tarpit.MaxDuration = config.Duration(100*time.Millisecond), config.Duration(100*time.Millisecond)
	srv, _ := startServer(t, cfg)
	base := "http://" + srv.Addrs()[0].String()
	words := strings.Fields("kettle teapot saucer mug filter beans sugar spoon tray cup jug lid boil pour")
	for round := range 4 {
		broken.Store(round > 0)
		for _, w := range words {
			guess(t, base, `{"query":"{ `+w+` { price } }"}`, false)
		}
		time.Sleep(50 * time.Millisecond) // for the scenarios to follow
	}
	if n := int(reached.Load()); n != 4*len(words) {
		t.Errorf("%d of %d requests reached the application", n, 4*len(words))
	}
}

// Nobody gets away with more than what is kept.
func TestKeptBodyKeepsToTheSetting(t *testing.T) {
	for _, c := range []struct {
		size, max int
		whole     bool
	}{{100, 1000, true}, {1000, 1000, true}, {1001, 1000, false}, {0, 1000, true}} {
		b := &keptBody{ReadCloser: io.NopCloser(bytes.NewReader(make([]byte, c.size))), max: c.max}
		if b.whole() {
			t.Error("a body is whole before it has been read")
		}
		if n, err := io.Copy(io.Discard, b); err != nil || n != int64(c.size) {
			t.Errorf("%d bytes, %v", n, err)
		}
		if got := len(b.take()); got != min(c.size, c.max) || b.whole() != c.whole {
			t.Errorf("%d bytes with at most %d: %d kept, whole %t", c.size, c.max, got, b.whole())
		}
	}
}

// A password in the middle of a lot, or after what is inspected, is seen.
func TestPaddedGuessesAreSeen(t *testing.T) {
	var reached atomic.Int64
	status := http.StatusOK
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		reached.Add(1)
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(status)
	}))
	t.Cleanup(up.Close)
	for name, c := range map[string]struct {
		before, after, status int
		length                bool
	}{
		"in the middle, 200":               {1200, 600, http.StatusOK, true},
		"in the middle, without a length":  {1200, 600, http.StatusOK, false},
		"after what is inspected, refused": {70 << 10, 0, http.StatusUnauthorized, true},
		"the same without a length":        {70 << 10, 0, http.StatusUnauthorized, false},
	} {
		cfg := scoringConfig(t, up.URL, config.ModeEnforce)
		cfg.Tarpit.DripInterval, cfg.Tarpit.MaxDuration = config.Duration(100*time.Millisecond), config.Duration(100*time.Millisecond)
		srv, _ := startServer(t, cfg)
		base := "http://" + srv.Addrs()[0].String()
		status = c.status
		reached.Store(0)
		for i := range 40 {
			guess(t, base, strings.Repeat("a=b&", c.before/4)+fmt.Sprintf("log=cook&pwd=%s%d", strings.Repeat("kettle", i%7+1), i*7919)+"&z="+strings.Repeat("c", c.after), c.length)
			time.Sleep(5 * time.Millisecond)
		}
		if n := reached.Load(); n > 25 {
			t.Errorf("%s: %d of 40 guesses reached the application", name, n)
		}
	}
}

// Whoever sends a planted key without saying how long the request is, is held
// from the next request on, unless the key was given to them.
func TestCanaryWithoutALengthIsReuse(t *testing.T) {
	var reached atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _ = io.Copy(io.Discard, r.Body); r.Method == http.MethodPost {
			reached.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(up.Close)
	for _, mode := range []string{config.ModeEnforce, config.ModeShadow} {
		cfg := deceptionConfig(t, up.URL, mode)
		cfg.Tarpit.DripInterval, cfg.Tarpit.MaxDuration = config.Duration(100*time.Millisecond), config.Duration(100*time.Millisecond)
		srv, _ := startServer(t, cfg)
		base := "http://" + srv.Addrs()[0].String()
		_, page := getAs(t, base, "/.env", "203.0.113.50", nil)
		planted := srv.Deception().Svc.Canaries.Find(page)
		if len(planted) == 0 {
			t.Fatal("no canary in the decoy")
		}
		reached.Store(0)
		send := func(ip, body, key string) {
			t.Helper()
			req, _ := http.NewRequest(http.MethodPost, base+"/api/keys/check", struct{ io.Reader }{strings.NewReader(body)})
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Api-Key", key)
			req.Header.Set("X-Forwarded-For", ip)
			req.Header.Set("User-Agent", "agent-"+ip)
			resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		reuse := func() uint64 { return srv.Deception().Svc.Stats().CanaryReuse }
		planting := `{"note":"` + strings.Repeat("kettle ", 300) + `","key":"` + planted[0] + `"}`

		send("198.51.100.51", `{"key":"one of their own"}`, "")
		send("198.51.100.51", `{"key":"one of their own"}`, "")
		if n := reuse(); n != 0 || reached.Load() != 2 {
			t.Errorf("%s: an ordinary key is %d reuses, and %d of 2 requests got through", mode, n, reached.Load())
		}
		reached.Store(0)
		send("198.51.100.52", planting, "")
		waitFor(t, func() bool { return reuse() == 1 })
		send("198.51.100.52", `{"key":"another"}`, "")
		if n, want := reached.Load(), map[string]int64{config.ModeEnforce: 1, config.ModeShadow: 2}[mode]; n != want {
			t.Errorf("%s: %d requests got through, want %d", mode, n, want)
		}
		if rec, ok := srv.Deception().Decisions().Lookup(clientFor("198.51.100.52"), "", time.Now(), decision.Skip{}); !ok || rec.Shadow != (mode == config.ModeShadow) {
			t.Errorf("%s: the decision is %+v", mode, rec)
		}
		if mode == config.ModeShadow {
			send("203.0.113.50", planting, "") // it was given to them
			send("198.51.100.53", `{}`, "")
			if n := reuse(); n != 1 {
				t.Errorf("%d reuses, want 1", n)
			}
			send("198.51.100.54", planting, planted[0]) // one request
			if n := reuse(); n != 2 {
				t.Errorf("%d reuses, want 2", n)
			}
			cfg.Deception.Enabled = false
			srv.reload(&cfg)
			send("198.51.100.55", planting, "")
			if n := reuse(); n != 2 {
				t.Errorf("%d reuses with deception off, want 2", n)
			}
		}
		if s, ok := srv.Scoring().Engine.Store().GetAt(scoring.Key{Kind: scoring.KeyIP, Val: "198.51.100.52"}, time.Now()); !ok || s.ShortDecoy == 0 {
			t.Errorf("%s: scoring does not know of it: %+v", mode, s)
		}
	}
}

// A planted key in UTF-16, which many applications read as well.
func TestCanaryInWideTextIsReuse(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(up.Close)
	srv, _ := startServer(t, deceptionConfig(t, up.URL, config.ModeShadow))
	base := "http://" + srv.Addrs()[0].String()
	_, page := getAs(t, base, "/.env", "203.0.113.50", nil)
	planted := srv.Deception().Svc.Canaries.Find(page)
	if len(planted) == 0 {
		t.Fatal("no canary in the decoy")
	}
	wide := strings.Join(strings.Split(`{"key":"`+planted[0]+`"}`, ""), "\x00") + "\x00"
	for i, body := range []io.Reader{strings.NewReader(wide), struct{ io.Reader }{strings.NewReader(wide)}} {
		req, _ := http.NewRequest(http.MethodPost, base+"/api/keys/check", body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", 60+i))
		req.Header.Set("User-Agent", fmt.Sprint("agent-", i))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		until := time.Now().Add(2 * time.Second)
		for srv.Deception().Svc.Stats().CanaryReuse != uint64(i+1) && time.Now().Before(until) { // #nosec G115 -- 0 and 1
			time.Sleep(5 * time.Millisecond)
		}
		if n := srv.Deception().Svc.Stats().CanaryReuse; n != uint64(i+1) { // #nosec G115 -- 0 and 1
			t.Errorf("request %d: %d reuses", i, n)
		}
	}
}
