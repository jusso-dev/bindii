package feeds

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The address of a private feed may hold what lets one read it. Errors go to
// the log, the state file and, through alerts, to other services, so they name
// the host and what went wrong, and no more.
func TestErrorsDoNotShowThePrivateAddress(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	var broken string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/hunter2-path")
		bundle := strings.HasSuffix(r.URL.Path, ".bundle.tar.zst")
		switch {
		case broken == "status" && !bundle, broken == "bundle status" && bundle:
			w.WriteHeader(http.StatusForbidden)
		case broken == "size" && !bundle:
			w.Header().Set("Content-Length", "999999999")
		case broken == "redirect":
			http.Redirect(w, r, "http://elsewhere.example/hunter2-path/?key=hunter2-query", http.StatusFound)
		case broken == "content" && bundle:
			_, _ = w.Write([]byte("something else"))
		case broken == "connection":
			panic(http.ErrAbortHandler)
		default:
			fs.ServeHTTP(w, r)
		}
	}))
	defer srv.Close()
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	host := strings.TrimPrefix(srv.URL, "https://")
	for _, broken = range []string{"status", "bundle status", "size", "redirect", "content", "connection"} {
		var log bytes.Buffer
		u, _ := newUpdater(t, srv, k, false)
		u.log = slog.New(slog.NewTextHandler(&log, nil))
		src := u.sources["community"]
		src.URL = "https://user:hunter2-password@" + host + "/hunter2-path/index.json?key=hunter2-query"
		u.sources["community"] = src
		err := u.Update(context.Background(), "community", false)
		if err == nil {
			t.Fatalf("%s: no error", broken)
		}
		st, lerr := u.Store().LoadState("community")
		if lerr != nil {
			t.Fatal(lerr)
		}
		for where, text := range map[string]string{"error": err.Error(), "state": st.LastError, "log": log.String()} {
			if strings.Contains(text, "hunter2") {
				t.Errorf("%s: the %s shows the address: %s", broken, where, text)
			}
		}
		if broken != "content" && broken != "redirect" && !strings.Contains(err.Error(), host) {
			t.Errorf("%s: the error does not name the host: %v", broken, err)
		}
		if broken == "status" && !strings.Contains(err.Error(), "403") {
			t.Errorf("the error does not say what went wrong: %v", err)
		}
	}
	// With a user and password, as with a private path, everything arrives.
	broken = ""
	var auth []string
	srv.Config.Handler = func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, pass, _ := r.BasicAuth()
			auth = append(auth, pass)
			h.ServeHTTP(w, r)
		})
	}(srv.Config.Handler)
	own, sink := newUpdater(t, srv, k, false)
	src := own.sources["community"]
	src.URL = "https://user:hunter2-password@" + host + "/hunter2-path/index.json?key=hunter2-query"
	own.sources["community"] = src
	if err := own.Update(context.Background(), "community", false); err != nil || sink.last().Version != "1.0.0" {
		t.Errorf("a feed behind a password: %v", err)
	}
	if want := []string{"hunter2-password", "hunter2-password"}; !slices.Equal(auth, want) {
		t.Errorf("passwords sent: %q, want %q", auth, want)
	}
	// What is not about the address can still be recognised.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u, _ := newUpdater(t, srv, k, false)
	if err := u.Update(ctx, "community", false); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled update: %v", err)
	}
}
