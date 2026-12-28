package cli

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel"

	adminapi "github.com/jusso-dev/bindii/internal/admin"
	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/lifecycle"
	"github.com/jusso-dev/bindii/internal/logging"
	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/proxy"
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
	if g.configPath == "" && packagedUnreadable() {
		return &ExitError{Code: ExitValidation, Err: fmt.Errorf("cannot read %s; run as the user bindii, or name another file with --config", packagedConfig)}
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
	logger, closer, err := logging.SetupWithLevel(logging.Options{Format: cfg.Logging.Format, File: cfg.Logging.File,
		MaxSize: int64(cfg.Logging.MaxSizeMB) << 20, MaxFiles: cfg.Logging.MaxFiles}, level)
	if err != nil {
		return &ExitError{Code: ExitFailure, Err: err}
	}
	defer func() { _ = closer.Close() }()
	slog.SetDefault(logger)
	if l := proxy.CollectBefore(); l > 0 {
		logger.Info("memory limit of the container or service found", "component", "lifecycle", "collect_garbage_before_mb", l>>20)
	}
	// Failed trace exports: by default each one is logged, as information.
	limit := logging.NewErrorLimiter(time.Minute)
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		if limit.Allow("tracing") {
			logger.Warn("tracing failed", "component", "observability", "error", err.Error())
		}
	}))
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
		ShutdownDelay:   cfg.Server.ShutdownDelay.D(),
		Log:             logger,
		OnReload: func() {
			// SIGHUP: reopen log files after rotation, then reload the
			// configuration, so that its result is in the new file.
			if r, ok := closer.(logging.Reopener); ok {
				if err := r.Reopen(); err != nil {
					logger.Error("log file not reopened; still writing to the old one", "error", err.Error())
				}
			}
			if r, ok := findReopener(components); ok {
				r.ReopenLogs()
			}
			_ = prov.Reload()
		},
	}
	if err := group.Run(ctx); err != nil {
		return &ExitError{Code: ExitFailure, Err: err}
	}
	return nil
}

// buildComponents wires the daemon. Later features add components here.
func buildComponents(prov config.Provider, logger *slog.Logger, info BuildInfo) ([]lifecycle.Component, error) {
	cfg := prov.Current().Config()

	engine := proxy.NewEngine(proxy.SettingsFromConfig(cfg), logger)
	proxySrv, err := proxy.NewServerBuild(prov, engine, logger, info.Version, info.Commit)
	if err != nil {
		return nil, err
	}

	admin := http.NewServeMux()
	admin.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	decisions := proxySrv.NewDecisionAPI()
	if decisions != nil {
		decisions.Register(admin)
	}
	admin.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "%s %s\n", orUnknown(info.Version), orUnknown(info.Commit))
	})
	// The Admin API: on the admin listener with a token, and on the Unix
	// socket where file permissions are the access control.
	backend := proxy.NewAdminBackend(proxySrv, info.Commit)
	auditPath := cfg.Admin.AuditFile
	if auditPath == "" {
		auditPath = filepath.Join(cfg.State.DataDir, "admin-audit.log")
	}
	audit, err := adminapi.OpenAudit(auditPath)
	if err != nil {
		return nil, fmt.Errorf("open the admin audit log: %w", err)
	}
	tokenPath := cfg.Admin.TokenFile
	if tokenPath == "" {
		tokenPath = filepath.Join(cfg.State.DataDir, "admin.token")
	}
	token, err := adminapi.LoadOrCreateToken(tokenPath)
	if err != nil {
		_ = audit.Close()
		return nil, fmt.Errorf("admin token: %w", err)
	}
	if mc := cfg.Observability.Metrics; mc.Enabled {
		// Who has set a token for the metrics does not expect that anybody on the
		// network can read them here. On loopback nothing changes.
		file := ""
		if !config.IsLoopbackAddr(cfg.Server.AdminListen) {
			file = mc.BearerTokenFile
		}
		h, err := metricsHandler(file, token)
		if err != nil {
			_ = audit.Close()
			return nil, err
		}
		admin.Handle("GET /metrics", h)
	}
	api := adminapi.New(adminapi.Options{Backend: backend, Token: token, Audit: audit, UI: cfg.Admin.UI, Log: logger})
	api.Register(admin)

	adminSrv := newHTTPServer(cfg.Server.AdminListen, admin, logger, "admin")
	adminSrv.RegisterOnShutdown(api.Shutdown)
	if decisions != nil {
		adminSrv.RegisterOnShutdown(decisions.Shutdown)
	}
	if cfg.Admin.TLS.Enabled() {
		cert, err := newCertReloader(cfg.Admin.TLS.CertFile, cfg.Admin.TLS.KeyFile, logger.With("component", "admin"))
		if err != nil {
			_ = audit.Close()
			return nil, fmt.Errorf("load admin TLS key pair: %w", err)
		}
		adminSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cert.get}
	}

	// Components stop in reverse order: admin-events (which owns the audit
	// log) is first so it stops last, after the admin servers have drained.
	comps := []lifecycle.Component{
		&funcComponent{name: "admin-events", run: backend.Run, close: audit.Close},
		&serverComponent{name: "admin", srv: adminSrv, log: logger},
	}
	if cfg.Admin.Socket != "" && runtime.GOOS != "windows" {
		sockMux := http.NewServeMux()
		api.Register(sockMux)
		sockMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
		sockSrv := newHTTPServer("", sockMux, logger, "admin-socket")
		sockSrv.ConnContext = adminapi.ConnContext
		sockSrv.RegisterOnShutdown(api.Shutdown)
		comps = append(comps, &serverComponent{name: "admin-socket", srv: sockSrv, log: logger, optional: true, addr: cfg.Admin.Socket,
			listen: func(ctx context.Context) (net.Listener, error) {
				return adminapi.ListenSocket(ctx, cfg.Admin.Socket, cfg.Admin.SocketGroup)
			}})
	}
	comps = append(comps, proxySrv)
	if mc := cfg.Observability.Metrics; mc.Enabled && mc.Listen != "" {
		mh, err := metricsHandler(mc.BearerTokenFile)
		if err != nil {
			_ = audit.Close()
			return nil, err
		}
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", mh)
		comps = append(comps, &serverComponent{name: "metrics", srv: newHTTPServer(mc.Listen, mux, logger, "metrics"), log: logger})
	}
	return comps, nil
}

// metricsHandler serves /metrics, requiring a bearer token when a token
// file is configured (always for a non-loopback listener of its own). The tokens
// in also are as good.
func metricsHandler(tokenFile string, also ...string) (http.Handler, error) {
	h := observe.Default.Handler()
	if tokenFile == "" {
		return h, nil
	}
	tok, err := adminapi.LoadOrCreateToken(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("metrics token: %w", err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		right := subtle.ConstantTimeCompare([]byte(got), []byte(tok))
		for _, t := range also {
			right |= subtle.ConstantTimeCompare([]byte(got), []byte(t))
		}
		if !ok || right != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="bindii-metrics"`)
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}), nil
}

// funcComponent runs a function until stopped.
type funcComponent struct {
	name   string
	run    func(context.Context)
	close  func() error
	cancel context.CancelFunc
	done   chan struct{}
}

func (f *funcComponent) Name() string { return f.name }

func (f *funcComponent) Start(context.Context) error {
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel, f.done = cancel, make(chan struct{})
	go func() { defer close(f.done); f.run(ctx) }()
	return nil
}

func (f *funcComponent) Stop(ctx context.Context) error {
	f.cancel()
	select {
	case <-f.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if f.close != nil {
		return f.close()
	}
	return nil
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
	name string
	srv  *http.Server
	// listen overrides the TCP listener (the admin Unix socket).
	listen func(context.Context) (net.Listener, error)
	// optional components log a start failure and carry on (the CLI falls
	// back to the TCP admin listener when the socket is missing).
	optional bool
	disabled bool
	addr     string // shown in the log instead of the listener's
	log      *slog.Logger
	ln       net.Listener
	done     chan error
	failed   chan error
}

// Failed implements lifecycle.Failer.
func (s *serverComponent) Failed() <-chan error {
	if s.disabled {
		return nil
	}
	return s.failed
}

func (s *serverComponent) Name() string { return s.name }

func (s *serverComponent) Start(ctx context.Context) error {
	var ln net.Listener
	var err error
	if s.listen != nil {
		ln, err = s.listen(ctx)
	} else {
		var lc net.ListenConfig
		ln, err = lc.Listen(ctx, "tcp", s.srv.Addr)
	}
	if err != nil {
		if s.optional {
			s.log.Warn("the admin socket cannot be made, so the command line uses server.admin_listen with the token instead; set admin.socket to a path that this user may write to, or to \"\"",
				"component", s.name, "error", err.Error())
			s.disabled = true
			return nil
		}
		return err
	}
	if s.srv.TLSConfig != nil {
		ln = tls.NewListener(ln, s.srv.TLSConfig)
	}
	s.ln = ln
	s.done = make(chan error, 1)
	s.failed = make(chan error, 1)
	addr := ln.Addr().String()
	if s.addr != "" {
		addr = s.addr
	}
	s.log.Info("listening", "component", s.name, "addr", addr)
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
	if s.disabled {
		return nil
	}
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

type logReopener interface{ ReopenLogs() }

func findReopener(comps []lifecycle.Component) (logReopener, bool) {
	for _, c := range comps {
		if r, ok := c.(logReopener); ok {
			return r, true
		}
	}
	return nil, false
}
