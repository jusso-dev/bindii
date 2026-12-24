package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/config"
)

// newHealthcheckCmd checks that the daemon answers on its admin listener.
// Distroless images have no shell or curl, so container healthchecks and
// Kubernetes exec probes call the binary itself. It needs no token:
// /healthz is unauthenticated.
func newHealthcheckCmd(g *globalOptions) *cobra.Command {
	var rawURL string
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "healthcheck",
		Short: "Exit 0 if the daemon is healthy (for container healthchecks)",
		Long: "healthcheck requests GET /healthz on the admin listener (server.admin_listen) and exits 0 on a 200 response,\n" +
			"1 if the daemon answers but is unhealthy, and 3 if it cannot be reached. It needs no admin token.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			target, client, err := healthTarget(g, rawURL, timeout)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			resp, err := client.Do(req)
			if err != nil {
				return &ExitError{Code: ExitUnreachable, Err: fmt.Errorf("%w: %s: %w", errDaemonUnreachable, target, err)}
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return &ExitError{Code: ExitFailure, Err: fmt.Errorf("unhealthy: %s returned %d: %s", target, resp.StatusCode, strings.TrimSpace(string(body)))}
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), map[string]string{"status": "ok", "url": target})
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "ok")
			return err
		},
	}
	cmd.Flags().StringVar(&rawURL, "url", "", "health URL (default: http(s)://<server.admin_listen>/healthz from the configuration)")
	cmd.Flags().DurationVar(&timeout, "timeout", 3*time.Second, "request timeout")
	return cmd
}

// healthTarget returns the health URL and a client. Without --url it uses
// the configured admin listener; a wildcard listen address is checked on
// loopback.
func healthTarget(g *globalOptions, rawURL string, timeout time.Duration) (string, *http.Client, error) {
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if rawURL != "" {
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", nil, &ExitError{Code: ExitValidation, Err: fmt.Errorf("--url must be an http or https URL (got %q)", rawURL)}
		}
		return u.String(), client, nil
	}
	cfg, err := loadConfigForCLI(g)
	if err != nil {
		return "", nil, &ExitError{Code: ExitValidation, Err: err}
	}
	base, tc, err := localAdmin(cfg)
	if err != nil {
		return "", nil, err
	}
	if tc != nil {
		client.Transport = &http.Transport{Proxy: nil, TLSClientConfig: tc}
	}
	return base + "/healthz", client, nil
}

// localAdmin returns the base URL of the admin listener as reached from
// this machine and, with TLS, how to verify it.
func localAdmin(cfg *config.Config) (string, *tls.Config, error) {
	host, port, err := net.SplitHostPort(cfg.Server.AdminListen)
	if err != nil {
		return "", nil, &ExitError{Code: ExitValidation, Err: fmt.Errorf("server.admin_listen %q: %w", cfg.Server.AdminListen, err)}
	}
	wildcard := false
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		wildcard = true
		host = "127.0.0.1"
		if ip != nil && ip.To4() == nil {
			host = "::1"
		}
	}
	if !cfg.Admin.TLS.Enabled() {
		return "http://" + net.JoinHostPort(host, port), nil, nil
	}
	tc := adminTLSConfig(cfg)
	if wildcard {
		// The admin certificate names the host operators use, not loopback:
		// verify the chain and that name while connecting to loopback.
		tc.ServerName = certServerName(cfg.Admin.TLS.CertFile)
	}
	return "https://" + net.JoinHostPort(host, port), tc, nil
}

// certServerName returns the first DNS name (or IP) in the PEM
// certificate at path, or "" when there is none.
func certServerName(path string) string {
	b, err := os.ReadFile(path) // #nosec G304 -- operator configured path
	if err != nil {
		return ""
	}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return ""
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return ""
		}
		if len(c.DNSNames) > 0 {
			return c.DNSNames[0]
		}
		if len(c.IPAddresses) > 0 {
			return c.IPAddresses[0].String()
		}
		return ""
	}
}
