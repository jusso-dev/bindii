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
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jusso-dev/bindii/internal/secretfile"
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
	// Actions are what the bouncer enforces, set by the program after parsing.
	Actions []string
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

// Parse parses the arguments and refuses what is left over. The parser stops at
// the first word that is no flag, and would ignore all flags after it.
func Parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err // reported by the flag set
	}
	if fs.NArg() > 0 {
		err := fmt.Errorf("unexpected argument %q: this and all that follows it would be ignored", fs.Arg(0))
		fmt.Fprintln(fs.Output(), err)
		return err
	}
	return nil
}

// ParseActions reads a comma-separated list of decision actions. A misspelt one
// would never match, and the bouncer would let everyone through.
func ParseActions(list string) (actions []string, err error) {
	for a := range strings.SplitSeq(list, ",") {
		switch a = strings.TrimSpace(a); a {
		case "":
		case "block", "tarpit", "challenge":
			actions = append(actions, a)
		default:
			return nil, fmt.Errorf("unknown action %q: use block, tarpit or challenge", a)
		}
	}
	if len(actions) == 0 {
		return nil, errors.New("no action to enforce: use block, tarpit or challenge")
	}
	return actions, nil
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

// ReadSecretFile reads a key or token from a file (see secretfile.Read).
func ReadSecretFile(path string) (string, error) { return secretfile.Read(path) }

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
		HTTPClient: hc, Handler: reportsLeftOut(h, c.Actions, log), Log: log, UserAgent: name})
}

// SignalContext returns a context cancelled on SIGINT or SIGTERM.
func SignalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}
