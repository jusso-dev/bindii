// Package smoke starts the real programs, as an operator does. Other tests look
// closer, but most of them only run on Linux, and Bindii is released for macOS
// and Windows as well.
package smoke

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// output is what a program has written so far.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// build returns the path of a program built from the source.
func build(t *testing.T, dir, name string) string {
	t.Helper()
	out := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", out, "github.com/jusso-dev/bindii/cmd/"+name) // #nosec G204 -- fixed names
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", name, err, b)
	}
	return out
}

// start runs a program in the background, and returns a function that stops it
// as a service manager does. Windows has no signal for that.
func start(t *testing.T, program string, args ...string) (out *output, stop func()) {
	t.Helper()
	out = &output{}
	cmd := exec.Command(program, args...) // #nosec G204 -- built above
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			if runtime.GOOS == "windows" {
				_ = cmd.Process.Kill()
				<-done
				return
			}
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("%s: %v\n%s", filepath.Base(program), err, out)
				}
			case <-time.After(20 * time.Second):
				_ = cmd.Process.Kill()
				t.Errorf("%s does not stop\n%s", filepath.Base(program), out)
			}
		})
	}
	t.Cleanup(stop)
	return out, stop
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// status asks for a page as the client ip, and returns 0 if there is no answer.
func status(url, ip string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", "smoke/"+ip)
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// becomes waits until f returns want.
func becomes(t *testing.T, what string, want int, f func() int, logs fmt.Stringer) {
	t.Helper()
	got := -1
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if got = f(); got == want {
			return
		}
	}
	t.Fatalf("%s: %d, want %d\n%s", what, got, want, logs)
}

func TestPrograms(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the programs")
	}
	dir := t.TempDir()
	bindii, bouncer := build(t, dir, "bindii"), build(t, dir, "bindii-bouncer-http")
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/shop" {
			http.NotFound(w, r)
		}
	}))
	defer app.Close()

	listen, admin, file := freeAddr(t), freeAddr(t), filepath.Join(dir, "bindii.yaml")
	configure := func(allow string) {
		text := fmt.Sprintf("mode: enforce\nserver: {listen: %q, admin_listen: %q, trusted_proxies: [\"127.0.0.1\"]}\nupstream: {url: %q}\nstate: {data_dir: %q}\nallowlist: {cidrs: [%s]}\nadmin: {socket: \"\"}\n",
			listen, admin, app.URL, filepath.Join(dir, "state"), allow)
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	configure("")
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		b, err := exec.CommandContext(ctx, bindii, append(args, "--config", file)...).CombinedOutput() // #nosec G204 -- built above
		if err != nil {
			t.Fatalf("bindii %s: %v\n%s", strings.Join(args, " "), err, b)
		}
		return string(b)
	}

	const blocked, other = "203.0.113.9", "203.0.113.10"
	shop := func(ip string) func() int { return func() int { return status("http://"+listen+"/shop", ip) } }
	log, stop := start(t, bindii, "serve", "--config", file)
	becomes(t, "the application through Bindii", http.StatusOK, shop(other), log)
	becomes(t, "a page that is not there", http.StatusNotFound, func() int { return status("http://"+listen+"/other", other) }, log)

	run("decisions", "add", "--scope", "ip", "--value", blocked, "--action", "block", "--duration", "1h")
	becomes(t, "a blocked client", http.StatusForbidden, shop(blocked), log)
	becomes(t, "another client", http.StatusOK, shop(other), log)
	if list := run("decisions", "list"); !strings.Contains(list, blocked) {
		t.Errorf("the decision is not in the list:\n%s", list)
	}

	key := regexp.MustCompile(`bdk_[A-Za-z0-9_-]+`).FindString(run("bouncers", "add", "smoke"))
	keyFile, check := filepath.Join(dir, "http.key"), freeAddr(t)
	if err := os.WriteFile(keyFile, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	bouncerLog, stopBouncer := start(t, bouncer, "-key-file", keyFile, "-api", "http://"+admin, "-listen", check, "-trusted-proxies", "127.0.0.1/32", "-cache", filepath.Join(dir, "cache.json"))
	becomes(t, "a blocked client at the bouncer", http.StatusForbidden, func() int { return status("http://"+check+"/check", blocked) }, bouncerLog)
	becomes(t, "another client at the bouncer", http.StatusOK, func() int { return status("http://"+check+"/check", other) }, bouncerLog)
	stopBouncer()

	// A change of the configuration is noticed.
	configure(`"` + blocked + `"`)
	becomes(t, "a blocked client that is allowlisted", http.StatusOK, shop(blocked), log)
	configure("")
	becomes(t, "and is not any more", http.StatusForbidden, shop(blocked), log)

	// Decisions are still there after a restart.
	stop()
	if _, err := net.DialTimeout("tcp", listen, time.Second); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Error("Bindii still listens")
	}
	log, _ = start(t, bindii, "serve", "--config", file)
	becomes(t, "another client after a restart", http.StatusOK, shop(other), log)
	becomes(t, "a blocked client after a restart", http.StatusForbidden, shop(blocked), log)
	if s := log.String(); strings.Contains(s, "panic") || strings.Contains(s, " ERROR ") || strings.Contains(s, `"level":"ERROR"`) {
		t.Errorf("the log has errors:\n%s", s)
	}
}
