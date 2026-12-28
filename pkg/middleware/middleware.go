// Package middleware embeds Bindii in a Go net/http application. It runs
// the same inspection pipeline as the standalone proxy.
//
//	b, err := middleware.New(middleware.Options{ConfigPath: "/etc/bindii/bindii.yaml"})
//	if err != nil { ... }
//	defer b.Close(context.Background())
//	srv := &http.Server{Addr: ":8080", Handler: b.Handler(appHandler),
//		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute}
//	srv.ListenAndServe()
//
// Handler has the standard func(http.Handler) http.Handler shape, so it
// works with Chi and any other net/http router directly. Gin and Echo
// adapters live in the separate modules
// github.com/jusso-dev/bindii/pkg/middleware/ginadapter and
// github.com/jusso-dev/bindii/pkg/middleware/echoadapter so this module
// does not depend on those frameworks.
package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/proxy"
)

// Config is the Bindii configuration. In embedded mode the settings of the
// listener and its connections, the upstream, proxy routes, TLS and logging
// (see Options.Logger) are ignored; everything else (mode, inspection,
// identity, scoring, scenarios, deception, tarpit and responses) applies.
type Config = config.Config

// DefaultConfig returns the built-in defaults, for callers that build the
// configuration in code.
func DefaultConfig() Config { return config.Defaults() }

// Options configure New. Set exactly one of ConfigPath or Config, or
// neither to use the defaults.
type Options struct {
	// ConfigPath is a YAML configuration file. It is watched and reloaded
	// like the daemon's configuration. BINDII_ environment overrides apply.
	ConfigPath string
	// Config is used instead of a file. It is validated and never reloaded.
	Config *Config
	// Logger receives Bindii's logs. Defaults to slog.Default().
	Logger *slog.Logger
	// UpstreamIsLocal reports that the wrapped handler serves the request
	// in process (the common case). When false the wrapped handler is
	// assumed to forward requests elsewhere, so Forwarded,
	// X-Forwarded-* and the other headers that name the client (see
	// docs/proxy.md) are removed before it runs, unless they come from
	// server.trusted_proxies, preventing client IP spoofing downstream.
	UpstreamIsLocal bool
	// CorrelationSecret is the per-deployment secret the correlation salt
	// is derived from. Give every replica the same value so they agree on
	// correlation keys. When empty, identity.correlation.secret_file is
	// used if set; otherwise a per-process secret is used and nothing is
	// written to disk.
	CorrelationSecret []byte
}

// Bindii is an embedded Bindii instance.
type Bindii struct {
	engine  *proxy.Engine
	prov    config.Provider
	local   bool
	log     *slog.Logger
	trusted atomic.Pointer[[]netip.Prefix]
	ident   *proxy.IdentityService
	score   *proxy.ScoringService
	scen    *proxy.ScenarioService
	decep   *proxy.DeceptionService
	gate    *proxy.RolloutGate
	chal    *proxy.Challenger

	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
}

// New validates the configuration and builds the pipeline.
func New(opts Options) (*Bindii, error) {
	if opts.ConfigPath != "" && opts.Config != nil {
		return nil, errors.New("middleware: set ConfigPath or Config, not both")
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	b := &Bindii{local: opts.UpstreamIsLocal, log: log.With("component", "middleware")}

	ctx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	started := false
	defer func() {
		if !started {
			cancel()
			_ = b.Close(ctx) // end what was started before the error
		}
	}()
	var rel *config.Reloadable
	switch {
	case opts.ConfigPath != "":
		r, err := config.NewReloadable(opts.ConfigPath, os.Environ(), nil, log)
		if err != nil {
			return nil, err
		}
		rel = r
		b.prov = r
	default:
		c := config.Defaults()
		if opts.Config != nil {
			c = *opts.Config
		}
		snap, err := config.FromConfig(c)
		if err != nil {
			return nil, err
		}
		b.prov = config.NewStatic(snap)
		for _, w := range snap.Warnings { // those of a file have been logged
			log.Warn("configuration warning", "component", "config", "warning", w)
		}
	}

	b.engine = proxy.NewEngine(proxy.SettingsFromConfig(b.prov.Current().Config()), log)
	ident, err := proxy.NewIdentityServiceWith(b.prov.Current().Config(), log, proxy.IdentityOptions{Secret: opts.CorrelationSecret, NoCreate: true})
	if err != nil {
		return nil, err
	}
	b.ident = ident
	b.engine.SetResolver(ident.Func())
	b.engine.SetHeaderStripper(ident.Strip())
	b.score = proxy.NewScoringService(b.prov.Current().Config(), b.engine, proxy.SessionSalt(ident.Secret), log)
	if b.prov.Current().Config().Scenarios.Enabled {
		b.scen = proxy.NewScenarioService(b.prov.Current().Config(), b.engine, b.score, log)
	}
	// Embedded mode has no separate upstream to probe; decoys that the
	// application serves must be removed from the configuration. The
	// default decoys for API-shaped paths (/mcp, /v1/chat/completions) are
	// left out in embedded mode unless configured explicitly, because an
	// embedding application is likely to serve them itself.
	decep, err := proxy.NewDeceptionService(b.prov.Current().Config(), b.engine, b.scen, false, ident.Secret, log)
	if err != nil {
		return nil, err
	}
	b.decep = decep
	// Decided from the parsed configuration on every reload: if the decoy
	// list is the built-in default, the API-shaped decoys are dropped.
	decep.SetDecoyFilter(embeddedDecoyFilter)
	decep.FeedScoring(b.score)
	decep.UseIdentity(ident)
	// Embedded mode keeps rollout state in memory: the embedding process
	// may not own a writable state directory.
	gate, err := proxy.NewRolloutGate(b.prov.Current().Config(), b.engine, proxy.GateOptions{Secret: ident.Secret}, log)
	if err != nil {
		return nil, err
	}
	b.gate = gate
	proxy.WireGate(gate, decep, b.score, b.scen)
	b.chal = proxy.NewChallenger(ident.Secret, b.prov.Current().Config())
	proxy.UseChallenger(b.engine, decep, b.chal)
	b.setTrusted(b.prov.Current().Config())

	if rel != nil {
		snaps, unsub := rel.Subscribe()
		b.wg.Add(2)
		go func() {
			defer b.wg.Done()
			if err := config.Watch(ctx, rel); err != nil {
				b.log.Error("configuration watcher stopped", "error", err.Error())
			}
		}()
		go func() {
			defer b.wg.Done()
			defer unsub()
			for {
				select {
				case <-ctx.Done():
					return
				case s := <-snaps:
					b.engine.Apply(proxy.SettingsFromConfig(s.Config()))
					b.setTrusted(s.Config())
					b.ident.Apply(s.Config())
					b.score.Apply(s.Config())
					if b.scen != nil {
						b.scen.Reload(s.Config())
					}
					b.decep.Apply(s.Config())
					b.gate.Reload(s.Config())
					b.chal.Apply(s.Config())
				}
			}
		}()
	}
	started = true
	return b, nil
}

func (b *Bindii) setTrusted(c *config.Config) {
	t, err := proxy.ParseTrusted(c.Server.TrustedProxies)
	if err != nil {
		t = nil // validated configuration never fails here
	}
	b.trusted.Store(&t)
}

// RolloutResume clears forced shadow after an automatic rollback. It
// returns false when no rollback was active. Embedded mode keeps rollout
// state in memory, so this is the way to resume without a restart.
func (b *Bindii) RolloutResume() bool { return b.gate.Resume() }

// RolloutStatus reports the rollout mode and whether an automatic rollback
// currently forces shadow, with its reason.
func (b *Bindii) RolloutStatus() (mode string, forcedShadow bool, reason string) {
	st := b.gate.Breaker.State()
	return b.gate.Mode(), st.Tripped, st.Reason
}

// Engine exposes the pipeline so later Bindii features can register
// stages and observers. It is not part of the stable API.
func (b *Bindii) Engine() *proxy.Engine { return b.engine }

// Handler wraps next with Bindii. Streaming (http.Flusher), WebSocket
// upgrades (http.Hijacker) and io.ReaderFrom keep working through it.
func (b *Bindii) Handler(next http.Handler) http.Handler {
	inner := b.engine.Handler(next)
	if b.local {
		return inner
	}
	// Strip spoofable forwarding headers before inspection, so neither the
	// stages nor the wrapped handler see values from untrusted peers.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.StripForwarded(r.Header, proxy.PeerTrusted(r.RemoteAddr, *b.trusted.Load()))
		inner.ServeHTTP(w, r)
	})
}

// Drain lets go of the clients Bindii is holding in its tarpit. Shutdown of
// the wrapped server waits for them otherwise, so register it there:
//
//	srv.RegisterOnShutdown(b.Drain)
func (b *Bindii) Drain() { b.decep.Svc.Tarpit.Drain() }

// Close stops everything Bindii runs in the background. Call it after the
// wrapped server has stopped handling requests. If ctx ends first, Close
// returns its error, and what is still running ends by itself.
func (b *Bindii) Close(ctx context.Context) error {
	b.once.Do(b.cancel)
	done := make(chan struct{})
	go func() { b.wg.Wait(); close(done) }()
	var errs []error
	select {
	case <-done:
	case <-ctx.Done():
		errs = append(errs, ctx.Err())
	}
	// Each of these ends what it runs also when ctx is done, and then only
	// does not wait for it.
	if b.scen != nil {
		errs = append(errs, b.scen.Close(ctx))
	}
	if b.decep != nil {
		errs = append(errs, b.decep.Close(ctx))
	}
	if b.gate != nil {
		errs = append(errs, b.gate.Close(ctx))
	}
	if b.score != nil {
		errs = append(errs, b.score.Close(ctx))
	}
	if b.ident != nil {
		errs = append(errs, b.ident.Close(ctx))
	}
	return errors.Join(errs...)
}

// embeddedDecoyFilter drops /mcp and /v1/chat/completions when the decoy
// list is exactly the built-in default; an explicit list is kept as is.
func embeddedDecoyFilter(in []*deception.Decoy) []*deception.Decoy {
	def := config.Defaults().Deception.Decoys
	if len(in) != len(def) {
		return in
	}
	for i := range in {
		if in[i].Path != def[i].Path || in[i].Match != def[i].Match || in[i].Response != def[i].Response {
			return in
		}
	}
	out := make([]*deception.Decoy, 0, len(in))
	for _, d := range in {
		if d.Path == "/mcp" || d.Path == "/v1/chat/completions" {
			continue
		}
		out = append(out, d)
	}
	return out
}
