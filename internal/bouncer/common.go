// Package bouncer holds the shared plumbing of the first-party bouncers:
// configuration of the Decision API connection, key loading, logging and
// signal handling.
package bouncer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// Common are the flags every bouncer accepts.
type Common struct {
	API       string
	KeyFile   string
	CACert    string
	CacheFile string
	Resync    time.Duration
	LogLevel  string
	LogFormat string
}

// Register adds the common flags.
func (c *Common) Register(fs *flag.FlagSet, name string) {
	fs.StringVar(&c.API, "api", envOr("BINDII_API_URL", "http://127.0.0.1:9876"), "Decision API base URL (env BINDII_API_URL)")
	fs.StringVar(&c.KeyFile, "key-file", os.Getenv("BINDII_API_KEY_FILE"), "file holding the bouncer API key, mode 0600 (env BINDII_API_KEY_FILE; or set BINDII_API_KEY)")
	fs.StringVar(&c.CACert, "ca-cert", "", "PEM CA bundle to trust for an https Decision API (system roots otherwise)")
	fs.StringVar(&c.CacheFile, "cache", "/var/lib/"+name+"/decisions.json", "decision cache file, so enforcement survives restarts (empty disables)")
	fs.DurationVar(&c.Resync, "resync", 10*time.Minute, "full resynchronisation interval")
	fs.StringVar(&c.LogLevel, "log-level", "info", "debug, info, warn or error")
	fs.StringVar(&c.LogFormat, "log-format", "json", "json or text")
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// Logger builds the logger.
func (c *Common) Logger(name string) *slog.Logger {
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(c.LogLevel))
	opts := &slog.HandlerOptions{Level: lv}
	var h slog.Handler = slog.NewJSONHandler(os.Stderr, opts)
	if c.LogFormat == "text" {
		h = slog.NewTextHandler(os.Stderr, opts)
	}
	return slog.New(h).With("bouncer", name)
}

// Key returns the API key from BINDII_API_KEY or the key file. A key file
// readable by group or others is refused on Unix.
func (c *Common) Key() (string, error) {
	if k := strings.TrimSpace(os.Getenv("BINDII_API_KEY")); k != "" {
		return k, nil
	}
	if c.KeyFile == "" {
		return "", errors.New("set BINDII_API_KEY or --key-file")
	}
	return ReadSecretFile(c.KeyFile)
}

// ReadSecretFile reads a secret from a file that only its owner can read.
func ReadSecretFile(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is readable by group or others (mode %v); chmod 600 it", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return "", err
	}
	k := strings.TrimSpace(string(b))
	if k == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return k, nil
}

// HTTPClient returns the Decision API client transport. TLS verification
// is always on; --ca-cert adds a private CA.
func (c *Common) HTTPClient() (*http.Client, error) {
	tr := &http.Transport{Proxy: nil, ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 90 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if c.CACert != "" {
		pem, err := os.ReadFile(c.CACert)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificates", c.CACert)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: tr}, nil
}

// NewClient builds the Decision API client for h.
func (c *Common) NewClient(name string, scopes []string, h client.Handler, log *slog.Logger) (*client.Client, error) {
	key, err := c.Key()
	if err != nil {
		return nil, err
	}
	hc, err := c.HTTPClient()
	if err != nil {
		return nil, err
	}
	return client.New(client.Options{URL: c.API, Key: key, Scopes: scopes, CacheFile: c.CacheFile, Resync: c.Resync,
		HTTPClient: hc, Handler: h, Log: log, UserAgent: name})
}

// SignalContext returns a context cancelled on SIGINT or SIGTERM.
func SignalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// IsNotExist reports a missing file.
func IsNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }
