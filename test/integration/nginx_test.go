//go:build integration

package integration

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/bouncer"
	"github.com/jusso-dev/bindii/pkg/client"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

// TestNginxAuthRequest runs a real Nginx with auth_request against the
// HTTP bouncer's check handler.
func TestNginxAuthRequest(t *testing.T) {
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		skipOrFail(t, "nginx not installed")
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app") }))
	defer app.Close()
	m := client.NewMatcher()
	m.Snapshot([]client.Decision{{ID: 1, Scope: "ip", Value: "203.0.113.66", Action: "block", ExpiresAt: time.Now().Add(time.Hour)}})
	h := &bouncer.CheckHandler{Matcher: m, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, Headers: bouncer.DefaultHeaders}
	check := httptest.NewServer(h)
	defer check.Close()

	dir := t.TempDir()
	port := freePort(t)
	// Workers may run as another user under sudo: make the prefix readable.
	_ = os.Chmod(dir, 0o755)
	conf := fmt.Sprintf(`daemon off;
pid %[1]s/nginx.pid;
error_log %[1]s/error.log;
events {}
http {
  access_log off;
  client_body_temp_path %[1]s/tmp; proxy_temp_path %[1]s/tmp; fastcgi_temp_path %[1]s/tmp; uwsgi_temp_path %[1]s/tmp; scgi_temp_path %[1]s/tmp;
  set_real_ip_from 127.0.0.1;
  real_ip_header X-Test-Client;
  server {
    listen 127.0.0.1:%[2]d;
    location = /_bindii_check {
      internal;
      proxy_pass %[3]s/check;
      proxy_pass_request_body off;
      proxy_set_header Content-Length "";
      proxy_set_header X-Forwarded-For $remote_addr;
    }
    location / {
      auth_request /_bindii_check;
      proxy_pass %[4]s;
    }
  }
}
`, dir, port, check.URL, app.URL)
	_ = os.MkdirAll(filepath.Join(dir, "tmp"), 0o700)
	cf := filepath.Join(dir, "nginx.conf")
	_ = os.WriteFile(cf, []byte(conf), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, nginx, "-c", cf, "-p", dir)
	if err := cmd.Start(); err != nil {
		skipOrFail(t, "nginx did not start: "+err.Error())
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	base := fmt.Sprintf("http://127.0.0.1:%d/", port)
	get := func(client string) int {
		req, _ := http.NewRequest("GET", base, nil)
		req.Header.Set("X-Test-Client", client)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	deadline := time.Now().Add(5 * time.Second)
	for get("192.0.2.1") == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if c := get("192.0.2.1"); c != 200 {
		b, _ := os.ReadFile(filepath.Join(dir, "error.log"))
		t.Fatalf("allowed client: %d\n%s", c, strings.TrimSpace(string(b)))
	}
	if c := get("203.0.113.66"); c != 403 {
		t.Fatalf("blocked client: %d", c)
	}
}

// skipOrFail skips locally but fails on CI, so a missing tool or
// privilege can never turn the integration job green without testing.
func skipOrFail(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatal(why)
	}
	t.Skip(why)
}
