package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/lifecycle"
	"github.com/jusso-dev/bindii/internal/logging"
)

func newServeCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run the Bindii daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runServe(cmd.Context(), g, info)
		},
	}
}

func runServe(ctx context.Context, g *globalOptions, info BuildInfo) error {
	if ctx == nil {
		ctx = context.Background()
	}
	prov, err := config.NewReloadable(g.configPath, os.Environ(), g.flagOverrides(), slog.New(slog.DiscardHandler))
	if err != nil {
		var errs config.Errors
		if errors.As(err, &errs) {
			for _, e := range errs {
				_, _ = fmt.Fprintln(os.Stderr, "config:", e.Error())
			}
		}
		return &ExitError{Code: ExitValidation, Err: fmt.Errorf("invalid configuration: %w", err)}
	}
	cfg := prov.Current().Config()

	level := new(slog.LevelVar)
	lv, _ := logging.ParseLevel(cfg.Logging.Level)
	level.Set(lv)
	logger, closer, err := logging.SetupWithLevel(logging.Options{Format: cfg.Logging.Format, File: cfg.Logging.File}, level)
	if err != nil {
		return &ExitError{Code: ExitFailure, Err: err}
	}
	defer func() { _ = closer.Close() }()
	slog.SetDefault(logger)
	prov.SetLogger(logger)
	for _, w := range prov.Current().Warnings {
		logger.Warn("configuration warning", "component", "config", "warning", w)
	}

	components, err := buildComponents(prov, logger, info)
	if err != nil {
		return &ExitError{Code: ExitFailure, Err: err}
	}

	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	go func() {
		if err := config.Watch(watchCtx, prov); err != nil {
			logger.Error("configuration watcher stopped", "component", "config", "error", err.Error())
		}
	}()
	active := prov.Current().Config()
	snaps, unsub := prov.Subscribe()
	defer unsub()
	go func() {
		for {
			select {
			case <-watchCtx.Done():
				return
			case s := <-snaps:
				if l, err := logging.ParseLevel(s.Config().Logging.Level); err == nil {
					level.Set(l)
				}
				if keys := config.RestartRequired(active, s.Config()); len(keys) > 0 {
					logger.Warn("configuration differs from startup values in keys that need a restart", "component", "config", "keys", keys)
				}
			}
		}
	}()

	group := &lifecycle.Group{
		Components:      components,
		ShutdownTimeout: cfg.Server.ShutdownTimeout.D(),
		Log:             logger,
		OnReload:        func() { _ = prov.Reload() },
	}
	if err := group.Run(ctx); err != nil {
		return &ExitError{Code: ExitFailure, Err: err}
	}
	return nil
}

// buildComponents wires the daemon. Later features add components here.
func buildComponents(prov config.Provider, logger *slog.Logger, info BuildInfo) ([]lifecycle.Component, error) {
	cfg := prov.Current().Config()
	up, err := url.Parse(cfg.Upstream.URL)
	if err != nil {
		return nil, err
	}
	trusted := make([]netip.Prefix, 0, len(cfg.Server.TrustedProxies))
	for _, p := range cfg.Server.TrustedProxies {
		pfx, err := config.ParsePrefixOrAddr(p)
		if err != nil {
			return nil, err
		}
		trusted = append(trusted, pfx)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = cfg.Upstream.Timeout.D()
	rp := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(up)
			// Rewrite starts from a copy with X-Forwarded-* removed. Keep the
			// inbound chain only when the peer is a trusted proxy.
			if peerTrusted(pr.In.RemoteAddr, trusted) {
				if v := pr.In.Header.Values("X-Forwarded-For"); len(v) > 0 {
					pr.Out.Header["X-Forwarded-For"] = append([]string(nil), v...)
				}
			}
			pr.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Warn("upstream request failed", "component", "proxy", "method", r.Method, "error", err.Error())
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
		ErrorLog: slog.NewLogLogger(logger.With("component", "proxy").Handler(), slog.LevelWarn),
	}
	proxySrv := newHTTPServer(cfg.Server.Listen, rp, logger, "proxy")

	admin := http.NewServeMux()
	admin.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	admin.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "%s %s\n", orUnknown(info.Version), orUnknown(info.Commit))
	})
	adminSrv := newHTTPServer(cfg.Server.AdminListen, admin, logger, "admin")
	if cfg.Admin.TLS.Enabled() {
		cert, err := tls.LoadX509KeyPair(cfg.Admin.TLS.CertFile, cfg.Admin.TLS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load admin TLS key pair: %w", err)
		}
		adminSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}

	return []lifecycle.Component{
		&serverComponent{name: "admin", srv: adminSrv, log: logger},
		&serverComponent{name: "proxy", srv: proxySrv, log: logger},
	}, nil
}

func peerTrusted(remoteAddr string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func newHTTPServer(addr string, h http.Handler, logger *slog.Logger, component string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(logger.With("component", component).Handler(), slog.LevelWarn),
	}
}

// serverComponent adapts an http.Server to lifecycle.Component.
type serverComponent struct {
	name   string
	srv    *http.Server
	log    *slog.Logger
	ln     net.Listener
	done   chan error
	failed chan error
}

// Failed implements lifecycle.Failer.
func (s *serverComponent) Failed() <-chan error { return s.failed }

func (s *serverComponent) Name() string { return s.name }

func (s *serverComponent) Start(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.srv.Addr)
	if err != nil {
		return err
	}
	if s.srv.TLSConfig != nil {
		ln = tls.NewListener(ln, s.srv.TLSConfig)
	}
	s.ln = ln
	s.done = make(chan error, 1)
	s.failed = make(chan error, 1)
	s.log.Info("listening", "component", s.name, "addr", ln.Addr().String())
	go func() {
		err := s.srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		} else if err != nil {
			s.failed <- err
		}
		s.done <- err
	}()
	return nil
}

func (s *serverComponent) Stop(ctx context.Context) error {
	err := s.srv.Shutdown(ctx)
	if err != nil {
		_ = s.srv.Close()
		return err
	}
	select {
	case err := <-s.done:
		return err
	case <-ctx.Done():
		_ = s.srv.Close()
		return ctx.Err()
	}
}
