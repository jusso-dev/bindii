package proxy

import (
	"context"
	"log/slog"
	"math"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/jusso-dev/bindii/internal/collab"
	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// CollabService reports signals to the community service when the
// operator has opted in. It never affects local detection or
// enforcement: observations are queued without blocking, and failures are
// only logged.
type CollabService struct {
	Client   *collab.Client
	log      *slog.Logger
	minScore atomic.Uint64 // math.Float64bits
	paused   atomic.Bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	gate     *RolloutGate
	// asn looks up an address's network (identity enrichment), for the
	// allowlist check and the shared ASN of decoy and scenario evidence.
	asn func(netip.Addr) uint32
}

// CollabOptions maps configuration to client options.
func CollabOptions(c *config.Config, version string, log *slog.Logger) collab.Options {
	k := c.Collab
	keyFile := k.NodeKeyFile
	if keyFile == "" {
		keyFile = filepath.Join(c.State.DataDir, "collab", "node.key")
	}
	return collab.Options{Endpoint: k.Endpoint, NodeKeyFile: keyFile, QueueFile: filepath.Join(c.State.DataDir, "collab", "queue.json"),
		MaxQueue: k.MaxQueue, BatchInterval: k.BatchInterval.D(), ShareSignals: k.ShareSignals, Version: version, Log: log,
		Privacy: collab.Privacy{HashSessionKeys: true, TruncatePaths: k.Privacy.TruncatePaths, DropQueryStrings: true, MinReportDelay: k.Privacy.MinReportDelay.D()}}
}

// NewCollabService returns nil when collaboration is not enabled.
func NewCollabService(c *config.Config, engine *Engine, ident *IdentityService, decep *DeceptionService, scen *ScenarioService, gate *RolloutGate, version string, log *slog.Logger) (*CollabService, error) {
	if !c.Collab.Enabled || !c.Collab.ShareSignals {
		return nil, nil
	}
	if log == nil {
		log = slog.Default()
	}
	cl, err := collab.NewClient(CollabOptions(c, version, log))
	if err != nil {
		return nil, err
	}
	s := &CollabService{Client: cl, log: log.With("component", "collab"), gate: gate}
	if ident != nil && ident.enricher != nil {
		s.asn = func(a netip.Addr) uint32 { return ident.enricher.Lookup(a).ASN }
	}
	s.minScore.Store(math.Float64bits(c.Collab.MinScore))
	decep.Svc.AddSink(s.onHit)
	if scen != nil {
		scen.AddSink(s)
	}
	engine.AddObserver(ObserverFunc(s.observe))
	s.log.Info("collaborative signal sharing enabled", "node_id", cl.NodeID(), "endpoint", c.Collab.Endpoint)
	return s, nil
}

// Start begins batching and uploading in the background.
func (s *CollabService) Start() {
	if s == nil || s.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.Client.Run(ctx) }()
}

// Reload applies the hot-reloadable settings. Sharing can be switched off, and
// on again if it was on at the start.
func (s *CollabService) Reload(c *config.Config) {
	if s == nil {
		return
	}
	s.minScore.Store(math.Float64bits(c.Collab.MinScore))
	paused := !c.Collab.Enabled || !c.Collab.ShareSignals
	s.Client.SetPaused(paused)
	if s.paused.Swap(paused) != paused {
		s.log.Info("collaborative signal sharing switched", "on", !paused)
	}
}

// allowlisted reports whether the client is one Bindii must not report
// (allowlisted by address, ASN or user agent, a verified crawler, a Web
// Bot Auth signer): false-flag protection starts at the node.
func (s *CollabService) allowlisted(c identity.Client) bool {
	if !c.IP.IsValid() {
		return true
	}
	if s.gate == nil {
		return false
	}
	return s.gate.exempts(c)
}

// client builds the identity of an address seen outside a request.
func (s *CollabService) client(ip, ua string) (identity.Client, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return identity.Client{}, false
	}
	c := identity.Client{IP: a.Unmap(), UserAgent: ua}
	if s.asn != nil {
		c.ASN = s.asn(c.IP)
	}
	return c, true
}

// onHit reports decoy hits and canary reuse, the strongest evidence.
func (s *CollabService) onHit(h deception.Hit) {
	var ev collab.Evidence
	switch h.Kind {
	case deception.HitDecoy:
		ev = collab.EvidenceDecoyHit
	case deception.HitCanaryReuse:
		ev = collab.EvidenceCanaryReuse
	default:
		return
	}
	if slices.Contains(h.Keys, embeddedKey) {
		return // the visitor of another site, who does not know
	}
	for _, k := range h.Keys {
		if k.Kind != scoring.KeyIP {
			continue
		}
		c, ok := s.client(k.Val, h.UserAgent)
		if !ok || s.allowlisted(c) {
			continue
		}
		s.Client.Report(collab.Observation{IP: k.Val, ASN: c.ASN, Decoy: h.Decoy, Evidence: ev, ObservedAt: h.Time})
	}
}

// observe reports requests whose behaviour score crossed the sharing
// threshold, with the client's fingerprints.
func (s *CollabService) observe(rc *RequestContext) {
	if rc.Rollout == OutcomeAllowlisted || !rc.Client.IP.IsValid() || rc.Client.Embedded {
		return
	}
	res, ok := rc.Annotations[AnnotationScoring].(scoring.Result)
	if !ok || res.Score < math.Float64frombits(s.minScore.Load()) {
		return
	}
	if s.allowlisted(rc.Client) {
		return
	}
	ip := rc.Client.IP.String()
	path := ""
	if rc.Request != nil {
		// Redacted as sent: once decoded, nothing shows which segments
		// carried encoded data, or that one was two.
		path, _ = scoring.NormalisePath(collab.RedactEncoded(scoring.RequestPath(rc.Request.URL)))
	}
	s.Client.Report(collab.Observation{IP: ip, ASN: rc.Client.ASN, JA4: rc.Client.JA4, H2: rc.Client.H2Fingerprint,
		Corr: corrOrEmpty(rc), Path: path, Evidence: collab.EvidenceScoreThreshold, Score: res.Score, ObservedAt: rc.ReceivedAt})
}

// Matched reports IP-scoped scenario matches that act on traffic. Log-only
// and staged scenarios are not evidence the operator has accepted.
func (s *CollabService) Matched(m scenario.Match) {
	ip := m.Key.Val
	if _, ok := hostOf(m.Key); ok && m.Key.Kind == scoring.KeyPrefix {
		ip = m.ClientIP // all addresses of an IPv6 host
	} else if m.Key.Kind != scoring.KeyIP {
		return
	}
	if m.Embedded || m.Action == "" || m.Action == "log" || strings.HasSuffix(m.Scenario, "@staged") {
		return
	}
	c, ok := s.client(ip, "")
	if !ok || s.allowlisted(c) {
		return
	}
	s.Client.Report(collab.Observation{IP: ip, ASN: c.ASN, Scenario: m.Scenario, Evidence: collab.EvidenceScenarioMatch, ObservedAt: m.Time})
}

func corrOrEmpty(rc *RequestContext) string {
	if rc.Client.CommonKey {
		return "" // a popular fingerprint identifies no one in particular
	}
	return rc.Client.CorrelationKey
}

// Close stops uploading and saves the queue.
func (s *CollabService) Close(ctx context.Context) error {
	if s == nil || s.cancel == nil {
		return nil
	}
	s.cancel()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
