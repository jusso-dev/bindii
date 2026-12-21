package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// adminClient talks to the daemon's Admin API: over the Unix socket by
// default, falling back to the TCP admin listener (with the admin token).
type adminClient struct {
	http  *http.Client
	base  string
	token string
	via   string // socket path or URL, for messages
}

// errDaemonUnreachable means no transport reached the daemon.
var errDaemonUnreachable = errors.New("the bindii daemon is not reachable")

func (g *globalOptions) adminClient() (*adminClient, error) {
	cfg, err := loadConfigForCLI(g)
	if err != nil {
		return nil, &ExitError{Code: ExitValidation, Err: err}
	}
	if g.adminURL != "" {
		return tcpAdminClient(cfg, g.adminURL)
	}
	var sockErr error
	if sock := cfg.Admin.Socket; sock != "" {
		// Use the socket only if it answers: a stale socket (after a crash)
		// or one this user may not open falls back to TCP with the token.
		d := net.Dialer{Timeout: 2 * time.Second}
		c, err := d.Dial("unix", sock)
		if err == nil {
			_ = c.Close()
			return &adminClient{via: sock, base: "http://bindii", http: &http.Client{Timeout: 6 * time.Minute, Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sock)
				}}}}, nil
		}
		sockErr = err
	}
	scheme := "http"
	if cfg.Admin.TLS.Enabled() {
		scheme = "https"
	}
	c, err := tcpAdminClient(cfg, scheme+"://"+cfg.Server.AdminListen)
	if err != nil && sockErr != nil {
		var ee *ExitError
		if errors.As(err, &ee) {
			hint := ""
			if errors.Is(sockErr, os.ErrPermission) {
				hint = " (add your user to admin.socket_group)"
			}
			ee.Err = fmt.Errorf("%w; admin socket %s: %w%s", ee.Err, cfg.Admin.Socket, sockErr, hint)
		}
	}
	return c, err
}

func tcpAdminClient(cfg *config.Config, raw string) (*adminClient, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, &ExitError{Code: ExitValidation, Err: fmt.Errorf("--admin-url must be an http or https URL (got %q)", raw)}
	}
	if u.Scheme == "http" && !config.IsLoopbackAddr(hostPort(u)) {
		return nil, &ExitError{Code: ExitValidation, Err: errors.New("refusing to send the admin token over plain HTTP to a non-loopback address; use https")}
	}
	tokenPath := cfg.Admin.TokenFile
	if tokenPath == "" {
		tokenPath = filepath.Join(cfg.State.DataDir, "admin.token")
	}
	tok := os.Getenv("BINDII_ADMIN_TOKEN")
	if tok == "" {
		b, err := os.ReadFile(tokenPath) // #nosec G304 -- operator configured path
		if err != nil {
			return nil, &ExitError{Code: ExitUnreachable, Err: fmt.Errorf("%w: no admin socket, and the admin token (%s) is not readable: %w",
				errDaemonUnreachable, tokenPath, err)}
		}
		tok = strings.TrimSpace(string(b))
	}
	tr := &http.Transport{}
	if u.Scheme == "https" {
		tr.TLSClientConfig = adminTLSConfig(cfg)
	}
	return &adminClient{via: u.String(), base: strings.TrimRight(u.String(), "/"), token: tok,
		http: &http.Client{Timeout: 6 * time.Minute, Transport: tr}}, nil
}

// adminTLSConfig trusts the configured admin certificate (often
// self-signed) in addition to the system roots. Verification stays on.
func adminTLSConfig(cfg *config.Config) *tls.Config {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.Admin.TLS.CertFile == "" {
		return tc
	}
	if pem, err := os.ReadFile(cfg.Admin.TLS.CertFile); err == nil { // #nosec G304 -- operator configured path
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(pem)
		tc.RootCAs = pool
	}
	return tc
}

func hostPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

// apiError is an error response from the Admin API.
type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return fmt.Sprintf("%s (HTTP %d)", e.Msg, e.Status) }

// do sends a request and decodes a JSON response into out (when non-nil).
func (c *adminClient) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return &ExitError{Code: ExitUnreachable, Err: fmt.Errorf("%w at %s: %w", errDaemonUnreachable, c.via, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(raw))
		}
		code := ExitFailure
		if resp.StatusCode == http.StatusBadRequest {
			code = ExitValidation
		}
		return &ExitError{Code: code, Err: &apiError{Status: resp.StatusCode, Msg: e.Error}}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// stream reads server-sent events, calling fn with each event name and
// data until ctx ends or the stream closes.
func (c *adminClient) stream(ctx context.Context, path string, fn func(event string, data []byte)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	hc := *c.http
	hc.Timeout = 0
	resp, err := hc.Do(req)
	if err != nil {
		return &ExitError{Code: ExitUnreachable, Err: fmt.Errorf("%w at %s: %w", errDaemonUnreachable, c.via, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return &ExitError{Code: ExitFailure, Err: &apiError{Status: resp.StatusCode, Msg: "event stream refused"}}
	}
	return readSSE(resp.Body, fn)
}

func readSSE(r io.Reader, fn func(event string, data []byte)) error {
	buf := make([]byte, 0, 64<<10)
	var event string
	var data []byte
	tmp := make([]byte, 32<<10)
	for {
		n, err := r.Read(tmp)
		buf = append(buf, tmp[:n]...)
		for {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				break
			}
			line := strings.TrimRight(string(buf[:i]), "\r")
			buf = buf[i+1:]
			switch {
			case line == "":
				if len(data) > 0 {
					fn(event, data)
				}
				event, data = "", nil
			case strings.HasPrefix(line, "event:"):
				event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				data = append(data, strings.TrimSpace(strings.TrimPrefix(line, "data:"))...)
			}
		}
		if len(buf) > 1<<20 {
			return errors.New("event stream line too long")
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// fallBackLocally reports whether a daemon-backed command should use the
// state directory instead: only when the daemon is unreachable (exit 3),
// never when the admin URL or configuration was rejected.
func fallBackLocally(err error) bool {
	if err == nil {
		return false
	}
	var ee *ExitError
	return errors.As(err, &ee) && ee.Code == ExitUnreachable
}
