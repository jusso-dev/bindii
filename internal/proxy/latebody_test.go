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
