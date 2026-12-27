package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/rollout"
)

// Server timeouts. WriteTimeout is deliberately zero: a non-zero write
// timeout would cut off long-lived streams (server-sent events, large
// downloads, gRPC streaming), and WebSocket connections are hijacked and
// have their deadlines cleared anyway. Clients that do not read are bounded by
// slowReaders instead. The idle timeout is server.idle_timeout.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 60 * time.Second
	maxHeaderBytes    = 32 << 10
)

// Server is the standalone reverse proxy. It implements the lifecycle
// Component and Failer interfaces.
type Server struct {
	prov   config.Provider
	log    *slog.Logger
	engine *Engine
	ident  *IdentityService
	score  *ScoringService
	scen   *ScenarioService
	decep  *DeceptionService
	collab *CollabService
	obs    *ObservabilityService
	// collabEnabled is collab.enabled at start.
	collabEnabled bool
	gate          *RolloutGate
	db            *decision.DB
	keys          *decision.Keys
	chal          *Challenger
	feeds         *FeedService
	// Version is the running Bindii version (feed min_bindii_version).
	Version string
	// Commit is the build commit (build info metric).
	Commit string
	// CrawlerResolver overrides DNS for crawler verification (the test
	// harness simulates verified crawlers). Set it with NewServerWith.
	CrawlerResolver rollout.Resolver
	// dbErr is why the decision database is not in use, if it is not: db and
	// keys are then nil.
	dbErr error
	// keysStop stops the bouncer key refresh.
	keysStop context.CancelFunc
	active   *config.Config // configuration the router was built from
	built    *config.Config // configuration the server was built from
	router   atomic.Pointer[Router]
	tlsMgr   *TLSManager

	// Capture configures the identity capture listeners (ClientHello
	// beneath crypto/tls, first client bytes above it, PROXY protocol).
	Capture identity.CaptureOptions
	// ConnContext is passed to every http.Server so per-connection data
	// (such as TLS fingerprints) can reach handlers.
	ConnContext func(ctx context.Context, c net.Conn) context.Context

	conns   *connTable
	servers []*http.Server
	lns     []net.Listener
	wg      sync.WaitGroup
	failed  chan error
	stop    context.CancelFunc

	upstreamErrors atomic.Uint64
}

// NewServer builds the proxy from the current configuration.
func NewServer(prov config.Provider, engine *Engine, log *slog.Logger) (*Server, error) {
	return NewServerVersion(prov, engine, log, "")
}

// NewServerVersion is NewServer with the running Bindii version.
func NewServerVersion(prov config.Provider, engine *Engine, log *slog.Logger, version string) (*Server, error) {
	return NewServerBuild(prov, engine, log, version, "")
}

// NewServerBuild is NewServer with the running Bindii version and commit.
func NewServerBuild(prov config.Provider, engine *Engine, log *slog.Logger, version, commit string) (*Server, error) {
	return NewServerWith(prov, engine, log, ServerOptions{Version: version, Commit: commit})
}

// ServerOptions configure NewServerWith.
type ServerOptions struct {
	Version, Commit string
	// CrawlerResolver overrides DNS for crawler verification.
	CrawlerResolver rollout.Resolver
}

// NewServerWith builds the proxy with options.
func NewServerWith(prov config.Provider, engine *Engine, log *slog.Logger, o ServerOptions) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		Version:         o.Version,
		Commit:          o.Commit,
		CrawlerResolver: o.CrawlerResolver,
		prov:            prov,
		log:             log.With("component", "proxy"),
		engine:          engine,
		failed:          make(chan error, 4),
		ConnContext:     identity.ConnContext,
	}
	engine.readers = newSlowReaders()
	cfg := prov.Current().Config()
	trusted, err := ParseTrusted(cfg.Server.TrustedProxies)
	if err != nil {
		return nil, err
	}
	pp := &atomic.Bool{}
	pp.Store(cfg.Server.ProxyProtocol)
	s.Capture = identity.CaptureOptions{
		ProxyProtocol: pp,
		Trusted:       identity.NewTrustSet(trusted),
		DebugCapture:  cfg.Identity.DebugCapture,
	}
	s.conns = newConnTable(connLimit(cfg.Server.MaxConnections, cfg.State.MaxMemoryMB), func(a netip.Addr) bool {
		return !a.IsGlobalUnicast() || a.IsPrivate() || sharedSpace.Contains(a) || s.Capture.Trusted.Contains(a)
	}, s.log)
	r, err := s.buildRouter(cfg)
	if err != nil {
		return nil, err
	}
	s.router.Store(r)
	s.active, s.built = cfg, cfg
	ident, err := NewIdentityService(cfg, log)
	if err != nil {
		return nil, err
	}
	s.ident = ident
	engine.SetResolver(ident.Func())
	engine.SetHeaderStripper(ident.Strip())
	s.score = NewScoringService(cfg, engine, SessionSalt(ident.Secret), log)
	if cfg.Scenarios.Enabled {
		s.scen = NewScenarioService(cfg, engine, s.score, log)
	}
	decep, err := NewDeceptionService(cfg, engine, s.scen, true, ident.Secret, log)
	if err != nil {
		return nil, err
	}
	s.decep = decep
	decep.FeedScoring(s.score)
	decep.UseIdentity(ident)
	err = s.openDecisions(cfg, log)
	for try := 1; decision.IsBusy(err) && try < 6; try++ { // each waits 5 seconds
		log.Warn("another process has locked the decision database; trying again")
		err = s.openDecisions(cfg, log)
	}
	if err != nil {
		if cfg.Inspection.FailMode == config.FailClosed {
			return nil, err
		}
		// A damaged file or a full disk must not take the application down.
		// Decisions stay in memory, and the file is left for the operator.
		s.dbErr = err
		log.Error("running without the decision database: stored decisions are not enforced, new ones are lost on restart, and bouncers are turned away until it is repaired and Bindii restarted",
			"file", filepath.Join(cfg.State.DataDir, decision.DBFile), "error", err.Error())
	}
	s.chal = NewChallenger(ident.Secret, cfg)
	UseChallenger(engine, decep, s.chal)
	gate, err := NewRolloutGate(cfg, engine, GateOptions{Secret: ident.Secret, Persist: true, Resolver: s.CrawlerResolver}, log)
	if err != nil {
		return nil, err
	}
	s.gate = gate
	wireGate(gate, decep, s.score, s.scen)
	fs, err := NewFeedService(cfg, decep.DecisionStore, s.score, s.scen, FeedOptions{BindiiVersion: s.Version}, log)
	if err != nil {
		return nil, err
	}
	s.feeds = fs
	wireFeeds(gate, decep, fs)
	s.collabEnabled = cfg.Collab.Enabled
	obs, err := NewObservabilityService(cfg, s, ObservabilityOptions{Version: s.Version, Commit: s.Commit, Secret: ident.Secret}, log)
	if err != nil {
		return nil, err
	}
	s.obs = obs
	// Collaboration failures never affect local detection: a node key or
	// queue problem is logged and Bindii runs without sharing.
	if cs, err := NewCollabService(cfg, engine, ident, decep, s.scen, gate, s.Version, log); err != nil {
		log.Error("collaborative signal sharing disabled", "err", err)
	} else {
		s.collab = cs
	}
	if cfg.TLS.Enabled {
		m, err := NewTLSManager(cfg.TLS)
		if err != nil {
			return nil, err
		}
		s.tlsMgr = m
	}
	return s, nil
}

func (s *Server) buildRouter(cfg *config.Config) (*Router, error) {
	trusted, err := ParseTrusted(cfg.Server.TrustedProxies)
	if err != nil {
		return nil, err
	}
	return NewRouter(RouterOptions{
		Routes:                cfg.Proxy.Routes,
		DefaultUpstream:       cfg.Upstream.URL,
		PreserveHost:          cfg.Upstream.PreserveHost,
		ResponseHeaderTimeout: min(cfg.Proxy.ResponseHeaderTimeout.D(), cfg.Upstream.Timeout.D()),
		IdleConnTimeout:       cfg.Proxy.IdleConnTimeout.D(),
		TrustedProxies:        trusted,
		Log:                   s.log,
		ErrorObserver:         func(*http.Request, error) { s.upstreamErrors.Add(1) },
	})
}

// Deception returns the deception service.
func (s *Server) Deception() *DeceptionService { return s.decep }

// openDecisions opens the persistent decision store and bouncer keys.
func (s *Server) openDecisions(cfg *config.Config, log *slog.Logger) error {
	db, err := decision.OpenDB(cfg.State.DataDir, log)
	if err != nil {
		return fmt.Errorf("open decision store: %w", err)
	}
	decs, next, err := db.Load(time.Now())
	if err != nil {
		_ = db.Close(context.Background())
		return fmt.Errorf("load decisions: %w", err)
	}
	boot, err := db.NextBoot()
	if err != nil {
		_ = db.Close(context.Background())
		return fmt.Errorf("decision store boot counter: %w", err)
	}
	store := decision.NewStore(decision.Options{MaxDecisions: cfg.DecisionAPI.MaxDecisions, Persister: db,
		Initial: decs, NextID: next, Boot: boot})
	keys, err := decision.NewKeys(db.SQL(), cfg.DecisionAPI.MaxBouncers)
	if err != nil {
		_ = db.Close(context.Background())
		return fmt.Errorf("load bouncer keys: %w", err)
	}
	s.db, s.keys = db, keys
	s.decep.UseDecisionStore(store)
	ctx, cancel := context.WithCancel(context.Background())
	s.keysStop = cancel
	go keys.Run(ctx)
	if len(decs) > 0 {
		s.log.Info("decisions restored", "count", store.Len())
	}
	return nil
}

// NewDecisionAPI returns a Decision API over this server's decisions, or nil
// when it is off. Each call returns a new one, with its own tokens, streams
// and Shutdown.
func (s *Server) NewDecisionAPI() *decision.API {
	cfg := s.prov.Current().Config()
	if !cfg.DecisionAPI.Enabled {
		return nil
	}
	return decision.NewAPI(decision.APIOptions{Store: s.decep.DecisionStore(), Keys: s.keys, DB: s.db,
		Keepalive: cfg.DecisionAPI.StreamKeepalive.D(), MaxStreams: cfg.DecisionAPI.MaxStreams, Log: s.log})
}

// Feeds returns the feed service.
func (s *Server) Feeds() *FeedService { return s.feeds }

// Rollout returns the rollout gate.
func (s *Server) Rollout() *RolloutGate { return s.gate }

// Scenarios returns the scenario service (nil when disabled).
func (s *Server) Scenarios() *ScenarioService { return s.scen }

// Scoring returns the scoring service.
func (s *Server) Scoring() *ScoringService { return s.score }

// Engine returns the request pipeline.
func (s *Server) Engine() *Engine { return s.engine }

// UpstreamErrors returns the number of failed upstream requests.
func (s *Server) UpstreamErrors() uint64 { return s.upstreamErrors.Load() }

// Name implements lifecycle.Component.
func (s *Server) Name() string { return "proxy" }

// Failed implements lifecycle.Failer.
func (s *Server) Failed() <-chan error { return s.failed }

// Handler returns the full proxy handler: pipeline plus router. The router
// is resolved per request so reloads apply to new requests while in-flight
// requests keep the router they started with.
func (s *Server) Handler() http.Handler {
	return limitBodies(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := r.Context().Value(watchedKey{}).(*watchedConn); ok {
			defer s.conns.request(c, r)()
		}
		// Capture the router on entry so a reload during a slow upload does
		// not retarget a request that has already started.
		s.engine.serve(w, r, s.router.Load())
	}), bodyIdle, bodyRate)
}

// sharedSpace is for carrier-grade NAT, and used by overlay networks and clouds.
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// watchedKey is where the context of a request has its connection.
type watchedKey struct{}

// ReopenLogs reopens the decision log (after log rotation; SIGHUP).
func (s *Server) ReopenLogs() { s.obs.ReopenLogs() }

// Observability returns the observability service.
func (s *Server) Observability() *ObservabilityService { return s.obs }

// SetObservability replaces the observability service before Start (the
// test harness captures the decision log). The caller closes the old one.
func (s *Server) SetObservability(o *ObservabilityService) { s.obs = o }

// routeFor returns the route template a request will use.
func (s *Server) routeFor(r *http.Request) string {
	if rt := s.router.Load(); rt != nil {
		return rt.RouteFor(r)
	}
	return "unmatched"
}

// Addrs returns the bound listener addresses (after Start).
func (s *Server) Addrs() []net.Addr {
	out := make([]net.Addr, 0, len(s.lns))
	for _, ln := range s.lns {
		out = append(out, ln.Addr())
	}
	return out
}

// Start binds listeners and begins serving.
func (s *Server) Start(ctx context.Context) error {
	cfg := s.built // not the current one: what is started was built from this
	h := s.Handler()
	var lc net.ListenConfig

	runCtx, cancel := context.WithCancel(context.Background())
	s.stop = cancel

	// Plain listener on server.listen.
	plain := h
	if cfg.TLS.Enabled && cfg.Proxy.RedirectHTTP {
		_, port, _ := net.SplitHostPort(cfg.TLS.Listen)
		plain = RedirectHTTPS(port)
	}
	if s.tlsMgr != nil {
		plain = s.tlsMgr.ACMEHandler(plain)
	}
	var protos http.Protocols
	protos.SetHTTP1(true)
	if cfg.Proxy.H2C {
		protos.SetUnencryptedHTTP2(true)
	}
	if err := s.listen(ctx, &lc, cfg.Server.Listen, plain, &protos, nil); err != nil {
		s.closeAll()
		return err
	}

	if cfg.TLS.Enabled {
		var tp http.Protocols
		tp.SetHTTP1(true)
		tp.SetHTTP2(true)
		tlsCfg := s.tlsMgr.Config([]string{"h2", "http/1.1"})
		if err := s.listen(ctx, &lc, cfg.TLS.Listen, h, &tp, tlsCfg); err != nil {
			s.closeAll()
			return err
		}
		if cfg.TLS.ACME.Enabled && cfg.TLS.ACME.HTTPListen != cfg.Server.Listen {
			_, port, _ := net.SplitHostPort(cfg.TLS.Listen)
			var hp http.Protocols
			hp.SetHTTP1(true)
			if err := s.listen(ctx, &lc, cfg.TLS.ACME.HTTPListen, s.tlsMgr.ACMEHandler(RedirectHTTPS(port)), &hp, nil); err != nil {
				s.closeAll()
				return err
			}
		}
	}

	if s.tlsMgr != nil {
		every := certCheck
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.tlsMgr.Watch(runCtx, every, s.log) }()
	}
	s.feeds.Start(feedsActive(cfg))
	s.collab.Start()
	s.obs.Start()
	snaps, unsub := s.prov.Subscribe()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer unsub()
		if cur := s.prov.Current().Config(); cur != s.built {
			s.reload(cur) // it changed before anybody had subscribed
		}
		for {
			select {
			case <-runCtx.Done():
				return
			case snap := <-snaps:
				s.reload(snap.Config())
			}
		}
	}()
	return nil
}

func (s *Server) listen(ctx context.Context, lc *net.ListenConfig, addr string, h http.Handler, protos *http.Protocols, tlsCfg *tls.Config) error {
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	ln = s.conns.listener(ln, s.engine.readers)
	if tlsCfg != nil {
		// ClientHello capture sits beneath crypto/tls and HTTP/2 or
		// HTTP/1 header capture above it.
		ln = identity.NewTLSPlainCaptureListener(tls.NewListener(identity.NewHelloCaptureListener(ln, s.Capture), tlsCfg))
	} else {
		ln = identity.NewPlainCaptureListener(ln, s.Capture)
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      0,
		IdleTimeout:       s.built.Server.IdleTimeout.D(),
		MaxHeaderBytes:    maxHeaderBytes,
		Protocols:         protos,
		TLSConfig:         tlsCfg,
		ConnState:         s.conns.state,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if w, ok := identity.Inner(c).(*watchedConn); ok {
				ctx = context.WithValue(ctx, watchedKey{}, w)
			}
			return s.ConnContext(ctx, c)
		},
		// TLS handshake noise from scanners is common, so server errors log
		// at warn and are rate limited by the handler's level filtering.
		ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	s.servers = append(s.servers, srv)
	s.lns = append(s.lns, ln)
	s.log.Info("listening", "addr", ln.Addr().String(), "tls", tlsCfg != nil)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case s.failed <- fmt.Errorf("serve %s: %w", ln.Addr(), err):
			default:
			}
		}
	}()
	return nil
}

func (s *Server) reload(cfg *config.Config) {
	s.ident.Apply(cfg)
	s.score.Apply(cfg)
	if s.scen != nil {
		s.scen.Reload(cfg)
	}
	s.decep.Apply(cfg)
	s.gate.Reload(cfg)
	s.chal.Apply(cfg)
	// Sharing signals and the community feed can be switched off at any
	// time, but only be switched on if they were at the start.
	fcfg := *cfg
	fcfg.Collab.Enabled = cfg.Collab.Enabled && s.collabEnabled
	if cfg.Collab.Enabled && (!s.collabEnabled || cfg.Collab.ShareSignals && s.collab == nil) {
		s.log.Warn("collaboration was off when Bindii started; it takes a restart to switch it on")
	}
	s.feeds.Reload(&fcfg, FeedOptions{BindiiVersion: s.Version})
	s.collab.Reload(cfg)
	s.obs.Reload(cfg)
	// Listeners share these, so a proxy removed from trusted_proxies stops
	// being able to set PROXY headers on the next connection.
	if trusted, err := ParseTrusted(cfg.Server.TrustedProxies); err == nil {
		s.Capture.Trusted.Store(trusted)
	}
	s.Capture.ProxyProtocol.Store(cfg.Server.ProxyProtocol)
	if s.tlsMgr != nil {
		if err := s.tlsMgr.Reload(cfg.TLS); err != nil {
			s.log.Error("certificate reload failed, keeping previous certificates", "error", err.Error())
		}
	}
	if !routerChanged(s.active, cfg) {
		s.engine.Apply(SettingsFromConfig(cfg))
		s.log.Info("proxy configuration applied")
		return
	}
	r, err := s.buildRouter(cfg)
	if err != nil {
		s.log.Error("route reload failed, keeping previous routes", "error", err.Error())
	} else {
		s.active = cfg
		old := s.router.Swap(r)
		// Idle connections of the old router are released; in-flight
		// requests finish on their existing connections.
		go func() {
			time.Sleep(time.Second)
			old.CloseIdle()
		}()
	}
	s.engine.Apply(SettingsFromConfig(cfg))
	s.log.Info("proxy configuration applied")
}

// routerChanged reports whether any key the router depends on changed, so
// unrelated reloads keep warm upstream connections.
func routerChanged(a, b *config.Config) bool {
	for _, k := range config.ChangedKeys(a, b) {
		for _, p := range []string{"upstream.", "proxy.routes", "proxy.response_header_timeout", "proxy.idle_conn_timeout", "server.trusted_proxies"} {
			if k == p || len(k) > len(p) && k[:len(p)] == p {
				return true
			}
		}
	}
	return false
}

// Stop stops accepting connections and drains in-flight requests.
func (s *Server) Stop(ctx context.Context) error {
	if s.stop != nil {
		s.stop()
	}
	s.decep.Svc.Tarpit.Drain() // or Shutdown would wait for the clients it holds
	var errs []error
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, srv := range s.servers {
		wg.Add(1)
		go func(srv *http.Server) {
			defer wg.Done()
			if err := srv.Shutdown(ctx); err != nil {
				_ = srv.Close()
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}(srv)
	}
	wg.Wait()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		errs = append(errs, ctx.Err())
	}
	if r := s.router.Load(); r != nil {
		r.CloseIdle()
	}
	// What follows saves state, also when draining has used up ctx.
	sctx, cancel := saveContext(ctx)
	defer cancel()
	if s.scen != nil {
		if err := s.scen.Close(sctx); err != nil {
			errs = append(errs, err)
		}
	}
	if err := s.decep.Close(sctx); err != nil {
		errs = append(errs, err)
	}
	if err := s.gate.Close(sctx); err != nil {
		errs = append(errs, err)
	}
	if s.keysStop != nil {
		s.keysStop()
	}
	if err := s.collab.Close(sctx); err != nil {
		errs = append(errs, err)
	}
	if err := s.feeds.Close(sctx); err != nil {
		errs = append(errs, err)
	}
	// The last decisions get their time whatever the others took, and are
	// saved before anything that waits for a server elsewhere.
	if s.db != nil {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTime)
		defer cancel()
		if err := s.db.Close(dctx); err != nil {
			errs = append(errs, err)
		}
	}
	if err := s.obs.Close(sctx); err != nil {
		errs = append(errs, err)
	}
	if err := s.score.Close(sctx); err != nil {
		errs = append(errs, err)
	}
	if err := s.ident.Close(sctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// saveTime is what saving state may take once a drain has overrun.
const saveTime = 5 * time.Second

// saveContext returns ctx, or one with saveTime left if ctx has less.
func saveContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if by, ok := ctx.Deadline(); ctx.Err() == nil && (!ok || time.Until(by) >= saveTime) {
		return ctx, func() {}
	}
	return context.WithTimeout(context.WithoutCancel(ctx), saveTime)
}

func (s *Server) closeAll() {
	if s.stop != nil {
		s.stop()
	}
	for _, ln := range s.lns {
		_ = ln.Close()
	}
}
