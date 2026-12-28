package proxy

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/logging"
)

// IdentityService owns the identity resolver, enrichment and correlation
// state and keeps them in step with configuration reloads.
type IdentityService struct {
	Resolver *identity.Resolver
	// Secret is the per-deployment secret; other components derive their
	// salts from it (for example session key hashing).
	Secret   []byte
	enricher *identity.Enricher
	stop     chan struct{}
	once     sync.Once
	wg       sync.WaitGroup
	corr     *identity.Correlator
	log      *slog.Logger
	seldom   *logging.ErrorLimiter
}

// IdentityOptions adjust how the identity service obtains its correlation
// secret.
type IdentityOptions struct {
	// Secret, when set, is used directly and no file is touched.
	Secret []byte
	// NoCreate disables creating a secret file in state.data_dir when
	// identity.correlation.secret_file is not set (embedded mode).
	NoCreate bool
}

// NewIdentityService builds identity resolution from configuration.
func NewIdentityService(cfg *config.Config, log *slog.Logger) (*IdentityService, error) {
	return NewIdentityServiceWith(cfg, log, IdentityOptions{})
}

// NewIdentityServiceWith is NewIdentityService with explicit secret
// handling.
func NewIdentityServiceWith(cfg *config.Config, log *slog.Logger, o IdentityOptions) (*IdentityService, error) {
	id := cfg.Identity
	std := config.Defaults().Identity
	enricher := identity.NewEnricher(identity.EnrichOptions{
		Optional: map[string]bool{std.GeoIP.ASNDB: true, std.GeoIP.CountryDB: true, std.DatacenterASNsFile: true, std.TorExitsFile: true},

		ASNDB:              id.GeoIP.ASNDB,
		CountryDB:          id.GeoIP.CountryDB,
		DatacenterASNsFile: id.DatacenterASNsFile,
		TorExitsFile:       id.TorExitsFile,
		PrefixesFile:       id.PrefixesFile,
	}, log)
	co := id.Correlation
	var secret []byte
	var err error
	switch {
	case len(o.Secret) > 0:
		secret = o.Secret
	case co.SecretFile == "" && o.NoCreate:
		err = errors.New("no correlation secret configured")
	default:
		secret, err = loadOrCreateSecret(co.SecretFile, cfg.State.DataDir)
	}
	if err != nil {
		// Without a persistent secret, keys differ per process and across
		// restarts; correlation still works within this process.
		log.Warn("correlation secret unavailable; using a per-process secret", "component", "identity", "error", err.Error())
		// One for everything that is derived from it: with an empty one, anybody
		// could work out the canary buckets and the session keys.
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
	}
	correlator := identity.NewCorrelator(secret, co.SaltRotation.D(), co.CommonThreshold, co.CommonWindow.D(), co.MaxKeys)
	opts, err := resolverOptions(cfg)
	if err != nil {
		return nil, err
	}
	s := &IdentityService{
		Secret:   secret,
		Resolver: identity.NewResolver(opts, enricher, correlator),
		enricher: enricher,
		corr:     correlator,
		stop:     make(chan struct{}),
		log:      log.With("component", "identity"),
		seldom:   logging.NewErrorLimiter(time.Hour),
	}
	s.noteNetworks(cfg)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		enricher.Run(s.stop, id.RefreshInterval.D())
	}()
	return s, nil
}

func resolverOptions(cfg *config.Config) (identity.ResolverOptions, error) {
	trusted, err := ParseTrusted(cfg.Server.TrustedProxies)
	if err != nil {
		return identity.ResolverOptions{}, err
	}
	return identity.ResolverOptions{
		TrustedProxies:        trusted,
		ForwardedHeaders:      cfg.Identity.ForwardedHeaders,
		JA4Header:             cfg.Identity.JA4Header,
		IncludeUserAgent:      cfg.Identity.Correlation.IncludeUserAgent,
		IncludeAcceptLanguage: cfg.Identity.Correlation.IncludeAcceptLanguage,
		DebugCapture:          cfg.Identity.DebugCapture,
	}, nil
}

// Apply updates reloadable resolver options and rechecks enrichment files.
func (s *IdentityService) Apply(cfg *config.Config) {
	if opts, err := resolverOptions(cfg); err == nil {
		s.Resolver.Apply(opts)
	}
	s.enricher.Refresh()
	s.noteNetworks(cfg)
}

// noteNetworks says that networks are allowlisted by their number, and nothing tells
// which addresses they have. Their clients are held like all others then.
func (s *IdentityService) noteNetworks(cfg *config.Config) {
	if a := cfg.Allowlist; len(a.ASNs)+len(a.ASNFiles) > 0 && !s.enricher.KnowsASNs() {
		s.log.Warn("allowlist.asns and allowlist.asn_files allow nobody, because there is no data on which network an address belongs to; install a database (identity.geoip.asn_db) or allow the networks with allowlist.cidrs",
			"asn_db", cfg.Identity.GeoIP.ASNDB)
	}
}

// SharedWithOthers reports that a fingerprint is in use by visitors who had no
// part in what the given addresses did: at least two, and more than those.
// They would suffer from a decision on the fingerprint.
func (s *IdentityService) SharedWithOthers(key string, took []netip.Addr) bool {
	nets := map[netip.Prefix]struct{}{}
	for _, a := range took {
		nets[identity.HostNet(a)] = struct{}{}
	}
	others := s.corr.Addresses(key) - len(nets)
	return others >= 2 && others > len(nets)
}

// Func returns the resolver as an engine Resolver.
func (s *IdentityService) Func() Resolver {
	return func(r *http.Request) identity.Client {
		c := s.Resolver.Resolve(r)
		if c.IPSource == identity.SourceRemoteAddr && (len(r.Header["X-Forwarded-For"]) > 0 || len(r.Header["Forwarded"]) > 0) {
			s.noteProxy(c.IP)
		}
		return c
	}
}

// noteProxy says, once an hour, that somebody with an internal address names clients
// and is not believed. A visitor from the internet may make that up, but this is most
// likely a load balancer in front of Bindii, whose address everybody has then. So it
// is if a trusted proxy names them in a way that is not read.
func (s *IdentityService) noteProxy(ip netip.Addr) {
	if s.Resolver.Trusts(ip) {
		if s.seldom.Allow("header") {
			s.log.Warn("a trusted proxy names the client in a header that cannot be read, so the proxy counts as the client, and all visitors as one; see identity.forwarded_headers",
				"address", ip.String())
		}
		return
	}
	if !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !sharedSpace.Contains(ip) || !s.seldom.Allow("proxy") {
		return
	}
	s.log.Warn("requests come from an internal address that names other clients, which is ignored; if this is your proxy or load balancer, add it to server.trusted_proxies, or all visitors count as one, and are held together for what one of them does",
		"address", ip.String())
}

// Strip returns a function that removes headers which must never reach
// the upstream. The engine runs it on every request.
func (s *IdentityService) Strip() func(*http.Request) { return s.Resolver.StripHeaders }

// Close stops background refresh and releases enrichment readers. Call it
// after request handling has stopped.
func (s *IdentityService) Close(ctx context.Context) error {
	s.once.Do(func() { close(s.stop) })
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.enricher.Close()
}

// loadOrCreateSecret reads the correlation secret, creating a random one
// with mode 0600 when the file does not exist.
func loadOrCreateSecret(path, dataDir string) ([]byte, error) {
	if path == "" {
		if dataDir == "" {
			return nil, errors.New("no secret_file and no state.data_dir")
		}
		path = filepath.Join(dataDir, "correlation.secret")
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
	for try := 0; err == nil && len(b) < 16 && try < 20; try++ {
		time.Sleep(50 * time.Millisecond) // another replica may be writing it
		b, err = os.ReadFile(path)        // #nosec G304 -- operator supplied path
	}
	if err == nil {
		if len(b) < 16 {
			return nil, fmt.Errorf("%s: secret shorter than 16 bytes", path)
		}
		return b, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator supplied path
	if err != nil {
		if errors.Is(err, fs.ErrExist) { // another replica created it first
			return loadOrCreateSecret(path, dataDir)
		}
		return nil, err
	}
	if _, err := f.Write(secret); err != nil {
		_ = f.Close()
		_ = os.Remove(path) // never leave a short secret behind
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return secret, nil
}
