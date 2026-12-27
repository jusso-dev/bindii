// Package smoke starts the real programs, as an operator does. Other tests look
// closer, but most of them only run on Linux, and Bindii is released for macOS
// and Windows as well.
package smoke

import (
	"bytes"
	"context"
	"encoding/json"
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
	"slices"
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
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if got = f(); got == want {
			return
		}
	}
	t.Fatalf("%s: %d, want %d\n%s", what, got, want, logs)
}

// cloudAPI stands in for the parts of Cloudflare and AWS WAF that the bouncers use.
type cloudAPI struct {
	mu    sync.Mutex
	lists map[string][]string // what is blocked, by the name of the list
}

func (c *cloudAPI) list(name string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Sorted(slices.Values(c.lists[name]))
}

func (c *cloudAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	type item struct {
		ID      string `json:"id"`
		IP      string `json:"ip"`
		Comment string `json:"comment"`
	}
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	if op, ok := strings.CutPrefix(r.Header.Get("X-Amz-Target"), "AWSWAF_20190729."); ok {
		var in struct {
			Name      string
			Addresses []string
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if op == "UpdateIPSet" {
			c.lists[in.Name] = in.Addresses
		}
		reply(map[string]any{"LockToken": "lock", "IPSet": map[string]any{"Addresses": c.lists[in.Name]}})
		return
	}
	if r.Header.Get("Authorization") != "Bearer cloud-token" || r.URL.Path != "/accounts/acc/rules/lists/blocked/items" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	items := []item{}
	switch r.Method {
	case http.MethodGet:
		for _, ip := range c.lists["cloudflare"] {
			items = append(items, item{ip, ip, "bindii"})
		}
	case http.MethodPost:
		_ = json.NewDecoder(r.Body).Decode(&items)
		for _, x := range items {
			c.lists["cloudflare"] = append(c.lists["cloudflare"], x.IP)
		}
	case http.MethodDelete:
		var in struct{ Items []item }
		_ = json.NewDecoder(r.Body).Decode(&in)
		for _, x := range in.Items {
			c.lists["cloudflare"] = slices.DeleteFunc(c.lists["cloudflare"], func(ip string) bool { return ip == x.ID })
		}
	}
	reply(map[string]any{"success": true, "result": items})
}

func TestPrograms(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the programs")
	}
	dir := t.TempDir()
	bindii, bouncer, cloud := build(t, dir, "bindii"), build(t, dir, "bindii-bouncer-http"), build(t, dir, "bindii-bouncer-cloud")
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

	// The bouncers for a cloud list what is blocked, and take it off again.
	edge := &cloudAPI{lists: map[string][]string{}}
	api := httptest.NewServer(edge)
	defer api.Close()
	tokenFile := filepath.Join(dir, "cloud.token")
	if err := os.WriteFile(tokenFile, []byte("cloud-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "not-a-real-key")
	t.Setenv("AWS_SESSION_TOKEN", "")
	common := []string{"-key-file", keyFile, "-api", "http://" + admin, "-interval", "200ms", "-cache"}
	cfLog, stopCF := start(t, cloud, append([]string{"cloudflare", "-account", "acc", "-list", "blocked", "-token-file", tokenFile, "-api-base", api.URL}, append(common, filepath.Join(dir, "cf.json"))...)...)
	awsLog, stopAWS := start(t, cloud, append([]string{"aws-waf", "-region", "us-east-1", "-ipv4-set", "four:id4", "-ipv6-set", "six:id6", "-endpoint", api.URL}, append(common, filepath.Join(dir, "aws.json"))...)...)
	run("decisions", "add", "--scope", "cidr", "--value", "2001:db8:1::/48", "--action", "block", "--duration", "1h")
	listed := func(list string, want ...string) func() int {
		return func() int {
			if slices.Equal(edge.list(list), want) {
				return http.StatusOK
			}
			return 0
		}
	}
	becomes(t, "the list at Cloudflare", http.StatusOK, listed("cloudflare", "2001:db8:1::/48", blocked), cfLog)
	becomes(t, "the IPv4 set at AWS", http.StatusOK, listed("four", blocked+"/32"), awsLog)
	becomes(t, "the IPv6 set at AWS", http.StatusOK, listed("six", "2001:db8:1::/48"), awsLog)
	run("decisions", "delete", "--scope", "cidr", "--value", "2001:db8:1::/48")
	becomes(t, "the list at Cloudflare without it", http.StatusOK, listed("cloudflare", blocked), cfLog)
	becomes(t, "the IPv6 set at AWS without it", http.StatusOK, listed("six"), awsLog)
	stopCF()
	stopAWS()
	if s := cfLog.String() + awsLog.String(); strings.Contains(s, "cloud-token") || strings.Contains(s, "not-a-real-key") || strings.Contains(s, key) {
		t.Error("a bouncer logs a secret")
	}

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
