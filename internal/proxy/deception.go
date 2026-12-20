package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// annotationDecoy marks a request that hit a decoy; the scoring event
// builder reads it.
const annotationDecoy = "decoy"

// DeceptionService wires decoys, canaries, the tarpit and uniform
// responses into the pipeline. It also owns the local decision backend
// that applies decoy, canary and scenario decisions to later requests
// until the decision store (issue #8) takes over.
type DeceptionService struct {
	probeMu     sync.Mutex
	probed      map[string]string // decoy Key -> reason, decoys the upstream serves
	clear       map[string]bool   // decoys probed clear (safe to enable)
	ctx         context.Context
	decoyFilter func([]*deception.Decoy) []*deception.Decoy
	decoyCfg    []*deception.Decoy
	probeOn     bool
	// sessionKey hashes the request's session token (set by FeedScoring).
	sessionKey func(*RequestContext) string
	// onAbort receives tarpit early disconnects (fed into scoring).
	onAbort   func(deception.Hit)
	Svc       *deception.Service
	Decisions DecisionBackend
	local     *LocalDecisions
	log       *slog.Logger
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	mode      atomicString
	enabled   atomicBoolPtr
	// gate, when set, decides whether new decisions are shadow decisions
	// (shadow mode or forced shadow).
	gate atomic.Pointer[RolloutGate]
}

// DeceptionSettingsFromConfig maps configuration to service settings.
func DeceptionSettingsFromConfig(c *config.Config) deception.Settings {
	j := c.Responses.JitterMS
	var jmin, jmax time.Duration
	if len(j) == 2 {
		jmin, jmax = time.Duration(j[0])*time.Millisecond, time.Duration(j[1])*time.Millisecond
	}
	return deception.Settings{
		HitAction: c.Deception.HitAction, HitDuration: c.Deception.HitDecisionDuration.D(),
		ShadowServeDecoys: c.Deception.ShadowServeDecoys, GenericErrors: c.Responses.GenericErrors,
		JitterMin: jmin, JitterMax: jmax, TarpitEnabled: c.Tarpit.Enabled, LLMBait: c.Tarpit.LLMBait,
	}
}

func decoysFromConfig(c *config.Config) []*deception.Decoy {
	out := make([]*deception.Decoy, 0, len(c.Deception.Decoys))
	for _, d := range c.Deception.Decoys {
		out = append(out, &deception.Decoy{Path: d.Path, Match: d.Match, Response: d.Response, Canary: d.Canary, Methods: d.Methods})
	}
	return out
}

// NewDeceptionService builds the service, probes the upstream for decoy
// conflicts (proxy mode only), registers the pipeline stage, the tarpit
// and generic responders, and subscribes to scenario matches.
func NewDeceptionService(cfg *config.Config, pipeline *Engine, scen *ScenarioService, probeUpstream bool, secret []byte, log *slog.Logger) (*DeceptionService, error) {
	if log == nil {
		log = slog.Default()
	}
	// Canary marker and login-body HMAC derive from the deployment secret,
	// so replicas agree and values survive restarts.
	var canarySecret []byte
	if len(secret) > 0 {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte("bindii-canary"))
		canarySecret = m.Sum(nil)
	}
	reg := deception.NewRegistryWithSecret(cfg.Deception.MaxCanaries, cfg.Deception.CanaryTTL.D(), canarySecret)
	t := cfg.Tarpit
	tp := deception.NewTarpit(deception.TarpitOptions{
		DripBytes: t.DripBytes, DripInterval: t.DripInterval.D(), MaxDuration: t.MaxDuration.D(),
		MaxConnections: t.MaxConnections, MaxPerIP: t.MaxConnectionsPerIP, MaxTotalBufferMB: t.MaxTotalBufferMB,
	})
	decoys := decoysFromConfig(cfg)
	probeOn := probeUpstream && cfg.Deception.ExcludeIfUpstreamServes
	svc, err := deception.NewService(nil, DeceptionSettingsFromConfig(cfg), reg, tp, log)
	if err != nil {
		return nil, err
	}
	local := NewLocalDecisions(200000)
	d := &DeceptionService{Svc: svc, Decisions: local, local: local, log: log.With("component", "deception"),
		probed: map[string]string{}, clear: map[string]bool{}, decoyCfg: decoys, probeOn: probeOn}
	d.rebuild()
	d.mode.Store(cfg.Mode)
	d.enabled.Store(cfg.Deception.Enabled)
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.ctx = ctx
	d.wg.Add(1)
	go func() { defer d.wg.Done(); local.Run(ctx) }()
	if probeOn && cfg.Deception.Enabled {
		// The conflict check runs in the background so start-up is never
		// delayed. Until a decoy is known not to overlap a real route, it
		// stays disabled (a missing decoy costs nothing; an overlapping one
		// would tarpit real users).
		d.startProbe(ctx, cfg)
	}
	d.registerMetrics()

	svc.AddSink(d.onHit)
	if scen != nil {
		scen.AddSink(d)
	}
	pipeline.AddStageFirst(&deceptionStage{d: d})
	pipeline.SetDecoyResponder(d.serveDecoy)
	pipeline.SetResponder(ActionTarpit, d.respondTarpit)
	pipeline.SetResponder(ActionBlock, d.respondGeneric(http.StatusForbidden))
	// The challenge page arrives with the action engine (issue #8); until
	// then a challenge is answered like a block (with the uniform response
	// when generic_errors is on).
	pipeline.SetResponder(ActionChallenge, d.respondGeneric(http.StatusForbidden))
	pipeline.SetFailClosedResponder(d.respondGeneric(http.StatusServiceUnavailable))
	return d, nil
}

// probeAll probes every configured upstream. A decoy is clear only when
// every upstream reported it clear; served on any upstream wins.
func probeAll(ctx context.Context, cfg *config.Config, decoys []*deception.Decoy, log *slog.Logger) (served map[string]string, clear map[string]bool, pending int) {
	upstreams := []string{cfg.Upstream.URL}
	for _, r := range cfg.Proxy.Routes {
		upstreams = append(upstreams, r.Upstream)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	served = map[string]string{}
	clear = map[string]bool{}
	votes := map[string]int{}
	for _, u := range upstreams {
		res := deception.ProbeUpstream(ctx, u, decoys, nil, log)
		for k, v := range res.Served {
			served[k] = v
		}
		for k := range res.Clear {
			votes[k]++
		}
	}
	for _, dc := range decoys {
		k := dc.Key()
		if _, s := served[k]; s {
			continue
		}
		if votes[k] == len(upstreams) {
			clear[k] = true
		} else {
			pending++
		}
	}
	return served, clear, pending
}

// rebuild publishes the decoy configuration. With the conflict check on, a
// decoy is enabled only once it has been probed clear; served and pending
// decoys stay disabled. Probe state is owned here and never written into
// live decoys.
func (d *DeceptionService) rebuild() {
	d.probeMu.Lock()
	decoys := d.decoyCfg
	off := make(map[string]string, len(decoys))
	for _, dc := range decoys {
		k := dc.Key()
		if r, ok := d.probed[k]; ok {
			off[k] = r
		} else if d.probeOn && !d.clear[k] {
			off[k] = "conflict check pending"
		}
	}
	d.probeMu.Unlock()
	d.Svc.SetDecoys(decoys, off)
}

// applyProbe replaces the results for the probed decoys (a decoy that now
// answers 404 is re-enabled; one that now serves content is disabled).
func (d *DeceptionService) applyProbe(decoys []*deception.Decoy, served map[string]string, clear map[string]bool) {
	d.probeMu.Lock()
	for _, dc := range decoys {
		k := dc.Key()
		delete(d.probed, k)
		delete(d.clear, k)
		if r, ok := served[k]; ok {
			d.probed[k] = r
		} else if clear[k] {
			d.clear[k] = true
		}
	}
	d.probeMu.Unlock()
	d.rebuild()
}

// startProbe probes the current decoys in the background, retrying with
// backoff while any result is inconclusive.
func (d *DeceptionService) startProbe(ctx context.Context, cfg *config.Config) {
	cp := *cfg
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		backoff := 10 * time.Second
		for {
			d.probeMu.Lock()
			decoys := d.decoyCfg
			d.probeMu.Unlock()
			served, clear, pending := probeAll(ctx, &cp, decoys, d.log)
			d.applyProbe(decoys, served, clear)
			if pending == 0 || ctx.Err() != nil {
				if pending == 0 {
					d.log.Info("decoy conflict check completed", "disabled", len(served), "enabled", len(clear))
				}
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 10*time.Minute)
		}
	}()
}

// Apply updates reloadable settings, including the decoy list. Probe
// results survive reloads; decoys that a reload introduces stay disabled
// until the background conflict check clears them.
func (d *DeceptionService) Apply(cfg *config.Config) {
	d.Svc.Apply(DeceptionSettingsFromConfig(cfg))
	d.mode.Store(cfg.Mode)
	d.enabled.Store(cfg.Deception.Enabled)
	decoys := decoysFromConfig(cfg)
	if d.decoyFilter != nil {
		decoys = d.decoyFilter(decoys)
	}
	d.probeMu.Lock()
	known := map[string]bool{}
	for _, old := range d.decoyCfg {
		known[old.Key()] = true
	}
	fresh := false
	for _, nd := range decoys {
		if !known[nd.Key()] {
			fresh = true
		}
	}
	d.decoyCfg = decoys
	d.probeMu.Unlock()
	d.rebuild()
	if fresh && d.probeOn && cfg.Deception.Enabled && d.ctx != nil {
		d.startProbe(d.ctx, cfg)
	}
}

// SetDecoyFilter installs a filter applied to the decoy list on every
// reload (embedded mode drops API-shaped defaults with it).
func (d *DeceptionService) SetDecoyFilter(f func([]*deception.Decoy) []*deception.Decoy) {
	d.decoyFilter = f
	d.probeMu.Lock()
	d.decoyCfg = f(d.decoyCfg)
	d.probeMu.Unlock()
	d.rebuild()
}

// Close stops background work.
func (d *DeceptionService) Close(ctx context.Context) error {
	deceptionMu.Lock()
	delete(deceptionInstances, d)
	deceptionMu.Unlock()
	d.cancel()
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// onHit turns decoy hits and canary reuse into decisions on IP and
// correlation key. Hits seen in shadow mode create shadow decisions, which
// are logged but never enforced, so switching to enforce does not
// immediately act on clients flagged while in shadow.
func (d *DeceptionService) onHit(h deception.Hit) {
	if h.Kind == deception.HitTarpitAbort {
		if d.onAbort != nil {
			d.onAbort(h)
		}
		return
	}
	kind, ok := ParseActionKind(h.Action)
	if !ok || kind == ActionLog || h.Duration <= 0 {
		return
	}
	exp := h.Time.Add(h.Duration)
	for _, k := range h.Keys {
		switch k.Kind {
		case scoring.KeyIP:
			d.Decisions.Put(DecisionRecord{Key: k, Action: kind, Reason: string(h.Kind), Scenario: "bindii/decoy-hit", Origin: "decoy", Expires: exp, Shadow: h.Shadow})
		case scoring.KeyCorrelation:
			// A fingerprint can be imitated, and on a quiet site a popular
			// one may not be flagged common yet, so decisions on the
			// correlation key alone are capped at a short tarpit.
			ck, cexp := kind, exp
			if ck > ActionTarpit {
				ck = ActionTarpit
			}
			if lim := h.Time.Add(correlationDecisionMax); cexp.After(lim) {
				cexp = lim
			}
			d.Decisions.Put(DecisionRecord{Key: k, Action: ck, Reason: string(h.Kind), Scenario: "bindii/decoy-hit", Origin: "decoy", Expires: cexp, Shadow: h.Shadow})
		}
	}
}

// Matched implements MatchSink: scenario matches become decisions.
func (d *DeceptionService) Matched(m scenario.Match) {
	kind, ok := ParseActionKind(m.Action)
	if !ok || kind == ActionLog || m.Duration <= 0 || m.Key.Val == "" {
		return
	}
	shadow := d.shadow()
	if g := d.gate.Load(); g != nil {
		shadow = g.ShadowForKey(m.Key, m.Time)
	}
	d.Decisions.Put(DecisionRecord{Key: m.Key, Action: kind, Reason: "scenario", Scenario: m.Scenario, Origin: "scenario", Expires: m.Time.Add(m.Duration), Shadow: shadow})
}

// respondTarpit drips a plausible response to tarpitted clients, falling
// back to the uniform response when tarpit limits are reached.
func (d *DeceptionService) respondTarpit(w http.ResponseWriter, r *http.Request, rc *RequestContext) {
	st := d.Svc.Settings()
	if st.TarpitEnabled && rc.Client.IP.IsValid() {
		h := http.Header{}
		h.Set("Content-Type", "text/html; charset=utf-8")
		if err := d.Svc.Tarpit.Serve(w, r, rc.Client.IP, http.StatusOK, h, tarpitBody); err == nil {
			return
		}
	}
	d.Svc.WriteGeneric(r.Context(), w)
}

var tarpitBody = []byte("<!DOCTYPE html>\n<html><head><title>Loading</title></head><body><p>Please wait while we prepare your request.</p><!-- " +
	strings.Repeat("loading ", 64) + "--></body></html>\n")

// respondGeneric returns the responder for block and challenge. With
// generic_errors on, every flagged response is identical whatever the
// reason. Otherwise it is a plain status page.
func (d *DeceptionService) respondGeneric(status int) Responder {
	return func(w http.ResponseWriter, r *http.Request, rc *RequestContext) {
		if d.Svc.Settings().GenericErrors {
			d.Svc.WriteGeneric(r.Context(), w)
			return
		}
		d.Svc.Jitter(r.Context())
		writeGeneric(w, status)
	}
}

// deceptionStage runs first: it serves decoys, detects canary reuse and
// applies stored decisions to the request.
type deceptionStage struct{ d *DeceptionService }

func (s *deceptionStage) Name() string { return "deception" }

func (s *deceptionStage) Process(_ context.Context, rc *RequestContext) (Action, error) {
	d := s.d
	r := rc.Request
	keys := ClientKeys(rc.Client, "")
	// Order: stored decisions, then canary reuse, then decoys. A client
	// that is already flagged is tarpitted or blocked on decoy paths too,
	// so it cannot keep minting canaries.
	enabled := d.enabled.Load()
	session := ""
	if d.sessionKey != nil {
		session = d.sessionKey(rc)
	}
	var shadowRec *DecisionRecord
	// Disabling deception releases decoy and canary decisions; scenario and
	// other decisions still apply.
	if rec, ok := d.Decisions.Lookup(rc.Client, session, rc.ReceivedAt); ok && rec.Action > ActionLog && (enabled || rec.Origin != "decoy") {
		if !rec.Shadow {
			return Action{Kind: rec.Action, Reason: rec.Reason, Scenario: rec.Scenario, EnforceInShadow: rec.EnforceInShadow}, nil
		}
		// A shadow decision is only reported; decoys and canary checks
		// still run, so deception keeps working in shadow mode and after
		// a switch to enforce.
		shadowRec = &rec
	}
	if !enabled {
		if shadowRec != nil {
			return Action{Kind: shadowRec.Action, Reason: shadowRec.Reason, Scenario: shadowRec.Scenario, Shadow: true}, nil
		}
		return Action{}, nil
	}
	parts := []string{r.URL.RawQuery, r.URL.EscapedPath()}
	for _, vs := range r.Header {
		parts = append(parts, vs...)
	}
	if len(rc.bodyPrefix) > 0 {
		parts = append(parts, string(rc.bodyPrefix))
	}
	if c, ok := d.Svc.CheckCanaries(parts...); ok && !sameClient(c, keys) {
		shadow := d.shadow()
		if g := d.gate.Load(); g != nil {
			shadow = g.ShadowForRequest(rc)
		}
		d.Svc.RecordCanaryReuse(c, keys, r, shadow)
		rc.Annotations[annotationDecoy] = true
		return d.hitAction("canary_reuse"), nil
	}
	if dec := d.Svc.Match(r); dec != nil {
		rc.Annotations[annotationDecoy] = true
		rc.Annotations[annotationDecoyRef] = dec
		// Serving decoy content is not blocking anyone, so it happens in
		// shadow mode too (unless shadow_serve_decoys is off).
		return Action{Kind: ActionDecoy, Reason: "decoy_hit", Scenario: "bindii/decoy-hit"}, nil
	}
	if shadowRec != nil {
		return Action{Kind: shadowRec.Action, Reason: shadowRec.Reason, Scenario: shadowRec.Scenario, Shadow: true}, nil
	}
	return Action{}, nil
}

// annotationSession carries the hashed session key for decision lookups.
const annotationSession = "session.key"

// correlationDecisionMax caps decoy decisions made on a correlation key.
const correlationDecisionMax = time.Hour

// sameClient reports whether a canary was issued to one of the presenting
// client's own keys (an attacker paging through the fake MCP cursor it was
// given is still the same client, not a new one).
func sameClient(c deception.Canary, keys []scoring.Key) bool {
	for _, k := range keys {
		if k == c.IssuedTo {
			return true
		}
	}
	return false
}

// shadow reports whether new decisions are recorded as shadow decisions.
func (d *DeceptionService) shadow() bool {
	if g := d.gate.Load(); g != nil {
		return g.RecordShadow()
	}
	return d.mode.Load() == config.ModeShadow
}

// SetGate lets decisions follow the rollout gate's shadow state.
func (d *DeceptionService) SetGate(g *RolloutGate) { d.gate.Store(g) }

func (d *DeceptionService) hitAction(reason string) Action {
	st := d.Svc.Settings()
	kind, ok := ParseActionKind(st.HitAction)
	if !ok {
		kind = ActionTarpit
	}
	return Action{Kind: kind, Reason: reason, Scenario: "bindii/decoy-hit"}
}

// NeedsBody lets canaries in request bodies be detected.
func (s *deceptionStage) NeedsBody() bool { return s.d.enabled.Load() }

const annotationDecoyRef = "decoy.ref"

// serveDecoy is the responder for ActionDecoy.
func (d *DeceptionService) serveDecoy(w http.ResponseWriter, r *http.Request, rc *RequestContext, shadow bool, next http.Handler) {
	dec, _ := rc.Annotations[annotationDecoyRef].(*deception.Decoy)
	if dec == nil {
		writeGeneric(w, http.StatusNotFound)
		return
	}
	d.Svc.ServeDecoy(w, r, dec, ClientKeys(rc.Client, ""), shadow, next)
}

type atomicBoolPtr struct {
	mu sync.RWMutex
	v  bool
}

func (a *atomicBoolPtr) Store(v bool) { a.mu.Lock(); a.v = v; a.mu.Unlock() }
func (a *atomicBoolPtr) Load() bool   { a.mu.RLock(); defer a.mu.RUnlock(); return a.v }

// deceptionInstances tracks live services so metrics sum across every
// instance in the process (proxy plus any embedded middleware).
var (
	deceptionMu        sync.Mutex
	deceptionInstances = map[*DeceptionService]struct{}{}
	deceptionOnce      sync.Once
)

func eachDeception(f func(*deception.Service)) {
	deceptionMu.Lock()
	defer deceptionMu.Unlock()
	for d := range deceptionInstances {
		f(d.Svc)
	}
}

// registerMetrics exposes deception counters on the metrics registry,
// summed over all live instances.
func (d *DeceptionService) registerMetrics() {
	deceptionMu.Lock()
	deceptionInstances[d] = struct{}{}
	deceptionMu.Unlock()
	deceptionOnce.Do(func() {
		reg := observe.Default
		reg.CounterFunc("bindii_decoy_hits_total", "Requests to decoy routes.", []string{"decoy"}, func() []observe.Sample {
			sum := map[string]uint64{}
			eachDeception(func(s *deception.Service) {
				for k, v := range s.Stats().DecoyHits {
					sum[k] += v
				}
			})
			out := make([]observe.Sample, 0, len(sum))
			for k, v := range sum {
				out = append(out, observe.Sample{Labels: []string{k}, Value: float64(v)})
			}
			return out
		})
		reg.GaugeFunc("bindii_tarpit_active_connections", "Connections currently held in the tarpit.", nil, func() []observe.Sample {
			var n int64
			eachDeception(func(s *deception.Service) { n += s.Tarpit.Stats().Active })
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.CounterFunc("bindii_tarpit_seconds_total", "Total time connections were held in the tarpit.", nil, func() []observe.Sample {
			var n float64
			eachDeception(func(s *deception.Service) { n += s.Tarpit.Stats().HeldSeconds })
			return []observe.Sample{{Value: n}}
		})
		reg.CounterFunc("bindii_canary_reuse_total", "Canary values presented again by a different client.", nil, func() []observe.Sample {
			var n uint64
			eachDeception(func(s *deception.Service) { n += s.Stats().CanaryReuse })
			return []observe.Sample{{Value: float64(n)}}
		})
	})
}

// FeedScoring sends tarpit early disconnects to the scoring engine as
// synthetic events (status 499, "client closed request"), so an agent that
// keeps timing out and retrying builds up error and cadence signals.
func (d *DeceptionService) FeedScoring(score *ScoringService) {
	d.sessionKey = func(rc *RequestContext) string {
		return score.Engine.SessionKey(sessionToken(rc.Request, score.cookie.Load()))
	}
	d.onAbort = func(h deception.Hit) {
		for _, k := range h.Keys {
			if k.Kind != scoring.KeyIP {
				continue
			}
			ip, err := netip.ParseAddr(k.Val)
			if err != nil {
				continue
			}
			score.Engine.Enqueue(scoring.Event{
				Time: h.Time, Client: identity.Client{IP: ip, Prefix: identity.DefaultPrefix(ip)},
				Method: "GET", Path: "/(tarpit)", RawPath: "/(tarpit)", Status: 499,
			})
		}
	}
}
