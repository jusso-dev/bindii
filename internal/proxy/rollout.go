package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/logging"
	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/rollout"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// Gate is the final decision step. It runs after all detection stages and
// before the response action is applied, and decides whether the intended
// action is enforced or only recorded (shadow).
type Gate interface {
	// Apply returns the action to apply. An enforcing action with Shadow
	// set is recorded but not enforced.
	Apply(rc *RequestContext, a Action) Action
	// Mode returns the configured mode: shadow, canary or enforce.
	Mode() string
	// ForcedShadow reports whether the rollback breaker has forced shadow.
	ForcedShadow() bool
}

// Rollout outcomes recorded on the request and in metrics.
const (
	OutcomeEnforced       = "enforced"
	OutcomeShadow         = "shadow"
	OutcomeForcedShadow   = "forced_shadow"
	OutcomeCanaryExcluded = "canary_excluded"
	OutcomeAllowlisted    = "allowlisted"
	OutcomeGateError      = "gate_error"
)

// gateSettings are the reloadable gate settings.
type gateSettings struct {
	mode      string
	percent   int
	canaryKey string
	allow     *rollout.Allowlist
}

// RolloutGate implements Gate with shadow, canary and enforce modes,
// allowlists, verified crawlers, Web Bot Auth and the rollback breaker.
type RolloutGate struct {
	log      *slog.Logger
	limiter  *logging.ErrorLimiter
	now      func() time.Time
	settings atomic.Pointer[gateSettings]
	secret   []byte
	bucketer atomic.Pointer[rollout.Bucketer]
	rotation time.Duration // guarded by mu
	// decisionLog bounds "rollout decision" log lines (metrics stay complete).
	decisionLog *logSampler
	bots        atomic.Pointer[rollout.BotVerifier]
	wba         atomic.Pointer[rollout.WebBotAuth]
	Breaker     *rollout.Breaker
	Reporter    *rollout.Reporter
	// sessionKey hashes the session token for canary_key: session.
	sessionKey func(*RequestContext) string

	dataDir string
	persist bool

	mu        sync.Mutex
	persisted rollout.Persisted
	botCfg    config.VerifiedBots
	wbaCfg    config.WebBotAuth
	wbaCancel context.CancelFunc
	store     *decision.Store

	dynMu    sync.RWMutex
	dyn      map[netip.Addr]time.Time // remembered per-request allowlist verdicts
	dynOrder []netip.Addr             // the addresses in dyn in order, or nil when it has to be made
	dynDirty bool
	allowCfg config.Allowlist
	// allowRules fingerprints the rules in force, as read when they were
	// applied: rules live partly in files, which may have changed since.
	allowRules string
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

// GateOptions configure the gate.
type GateOptions struct {
	// Secret derives the canary salt (the deployment secret).
	Secret []byte
	// Persist keeps breaker state and the shadow report under
	// state.data_dir, and accepts resume requests from the CLI.
	Persist bool
	// Resolver overrides DNS for crawler verification (tests).
	Resolver rollout.Resolver
	// HTTPClient overrides the Web Bot Auth directory client (tests).
	HTTPClient *http.Client
	Now        func() time.Time
}

var (
	gateMetricsOnce sync.Once
	gateMu          sync.Mutex
	gateInstances   = map[*RolloutGate]struct{}{}
	actionsCounter  *observe.CounterVec
)

// NewRolloutGate builds the gate and registers it on the pipeline.
func NewRolloutGate(cfg *config.Config, pipeline *Engine, o GateOptions, log *slog.Logger) (*RolloutGate, error) {
	if log == nil {
		log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	g := &RolloutGate{
		log:      log.With("component", "rollout"),
		limiter:  logging.NewErrorLimiter(10 * time.Second),
		now:      o.Now,
		secret:   append([]byte(nil), o.Secret...),
		Breaker:  rollout.NewBreaker(breakerSettings(cfg), o.Now),
		Reporter: rollout.NewReporter(o.Now()),
		dataDir:  cfg.State.DataDir,
		persist:  o.Persist,
	}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	g.allowCfg, g.allowRules = cfg.Allowlist, rememberFingerprint(cfg.Allowlist)
	g.decisionLog = newLogSampler(decisionLogRate, o.Now)
	g.decisionLog.log = func(n uint64) {
		g.log.Info("rollout decision log lines suppressed", "count", n, "limit_per_second", decisionLogRate)
	}
	g.applyBucketer(cfg)
	if err := g.applySettings(cfg); err != nil {
		g.cancel()
		return nil, err
	}
	g.applyBots(cfg, o.Resolver)
	if err := g.applyWebBotAuth(cfg, o.HTTPClient); err != nil {
		g.cancel()
		return nil, err
	}
	if g.persist {
		g.restore(cfg)
	}
	g.Breaker.OnChange(g.onBreaker)
	g.registerMetrics()
	pipeline.SetGate(g)
	pipeline.AddObserver(ObserverFunc(g.observe))
	g.wg.Add(1)
	go func() { defer g.wg.Done(); g.loop(g.ctx) }()
	return g, nil
}

func breakerSettings(c *config.Config) rollout.BreakerSettings {
	r := c.Rollback
	return rollout.BreakerSettings{
		Enabled: r.Enabled, Window: r.Window.D(), MaxRate: r.MaxBlockRate, Multiplier: r.MaxBlockRateMultiplier,
		MinRequests: r.MinRequests, Cooldown: r.Cooldown.D(), AutoResume: r.AutoResume, ScenarioShare: r.ScenarioShare,
	}
}

func allowlistFromConfig(c *config.Config) (*rollout.Allowlist, error) {
	a := c.Allowlist
	spec := rollout.AllowlistSpec{CIDRs: a.CIDRs, CIDRFiles: a.CIDRFiles, ASNs: a.ASNs, ASNFiles: a.ASNFiles, Paths: a.Paths}
	for _, u := range a.UserAgents {
		spec.UserAgents = append(spec.UserAgents, rollout.UAEntrySpec{Match: u.Match, CIDRs: u.CIDRs})
	}
	return rollout.NewAllowlist(spec)
}

func (g *RolloutGate) applySettings(c *config.Config) error {
	al, err := allowlistFromConfig(c)
	if err != nil {
		return err
	}
	g.settings.Store(&gateSettings{mode: c.Mode, percent: c.Rollout.CanaryPercent, canaryKey: c.Rollout.CanaryKey, allow: al})
	return nil
}

// applyBucketer rebuilds the canary bucketer when the rotation changes.
func (g *RolloutGate) applyBucketer(c *config.Config) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := c.Rollout.CanarySaltRotation.D()
	if g.bucketer.Load() != nil && r == g.rotation {
		return
	}
	g.rotation = r
	g.bucketer.Store(rollout.NewBucketer(g.secret, r))
}

func (g *RolloutGate) applyBots(c *config.Config, res rollout.Resolver) {
	g.mu.Lock()
	defer g.mu.Unlock()
	vb := c.Allowlist.VerifiedBots
	if !vb.Enabled {
		g.bots.Store(nil)
		g.botCfg = vb
		return
	}
	if g.bots.Load() != nil && reflect.DeepEqual(vb, g.botCfg) {
		return
	}
	g.botCfg = vb
	g.bots.Store(rollout.NewBotVerifier(vb.Providers, res, vb.CacheTTL.D(), vb.DNSTimeout.D()))
}

func (g *RolloutGate) applyWebBotAuth(c *config.Config, client *http.Client) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	wb := c.Allowlist.WebBotAuth
	if g.wbaCfg.Enabled == wb.Enabled && reflect.DeepEqual(wb, g.wbaCfg) && (g.wba.Load() != nil) == wb.Enabled {
		return nil
	}
	if !wb.Enabled {
		g.stopWBALocked()
		g.wbaCfg = wb
		g.wba.Store(nil)
		return nil
	}
	// Build the new verifier first: a failed reload keeps the running one.
	v, err := rollout.NewWebBotAuth(rollout.WebBotAuthOptions{
		Directories: wb.TrustedDirectories, Authorities: wb.Authorities, CacheTTL: wb.CacheTTL.D(), ClockSkew: wb.MaxClockSkew.D(), MaxValidity: wb.MaxValidity.D(),
		Client: client, Now: g.now, Log: g.log,
	})
	if err != nil {
		return err
	}
	g.stopWBALocked()
	g.wbaCfg = wb
	ctx, cancel := context.WithCancel(g.ctx)
	g.wbaCancel = cancel
	g.wba.Store(v)
	g.wg.Add(1)
	go func() { defer g.wg.Done(); v.Run(ctx) }()
	return nil
}

func (g *RolloutGate) stopWBALocked() {
	if g.wbaCancel != nil {
		g.wbaCancel()
		g.wbaCancel = nil
	}
}

// Reload updates reloadable settings. An invalid allowlist file keeps the
// previous allowlist.
func (g *RolloutGate) Reload(c *config.Config) {
	g.mu.Lock()
	store := g.store
	g.mu.Unlock()
	if store != nil && c.Mode == config.ModeShadow {
		// Before anything else changes, or bouncers would be told to block
		// clients that only the old allowlist covers. The other way round,
		// the store learns the mode last.
		store.SetEnforcement(true, g.Breaker.Tripped())
	}
	prev := g.settings.Load().mode
	rules := rememberFingerprint(c.Allowlist)
	if err := g.applySettings(c); err == nil {
		if rememberFingerprint(c.Allowlist) != rules {
			rules = "" // a file changed while it was read: unknown
		}
		g.applyAllowRules(c, rules)
	} else {
		// The allowlist is one unit: verified crawlers and signed bots keep
		// their previous settings too.
		g.log.Error("allowlist reload failed, keeping the previous allowlist", "error", err.Error())
		cur := *g.settings.Load()
		cur.mode, cur.percent, cur.canaryKey = c.Mode, c.Rollout.CanaryPercent, c.Rollout.CanaryKey
		g.settings.Store(&cur)
	}
	g.applyBucketer(c)
	g.Breaker.Apply(breakerSettings(c))
	if store != nil {
		// Decisions on clients the new allowlist covers stop being
		// enforced, by bouncers too.
		if n := store.Reexempt(); n > 0 {
			g.log.Info("allowlist change released stored decisions", "count", n)
		}
	}
	if prev != c.Mode {
		g.log.Info("rollout mode changed", "from", prev, "to", c.Mode)
		g.modeChanged(c)
		g.syncStore()
	}
}

// applyAllowRules applies the crawler and signature settings that go with a
// new allowlist, and forgets the clients remembered under the old rules.
// rules is the fingerprint of the new ones.
func (g *RolloutGate) applyAllowRules(c *config.Config, rules string) {
	g.applyBots(c, nil)
	if err := g.applyWebBotAuth(c, nil); err != nil {
		g.log.Error("web bot auth reload failed", "error", err.Error())
		rules = "" // unknown: the next reload forgets
	}
	g.mu.Lock()
	changed := rules == "" || rules != g.allowRules
	g.allowCfg, g.allowRules = c.Allowlist, rules
	g.mu.Unlock()
	if changed {
		// After the new rules are in place, or requests would go on being
		// remembered under the old ones.
		g.forgetDynamic()
	}
}

// Mode implements Gate.
func (g *RolloutGate) Mode() string { return g.settings.Load().mode }

// ForcedShadow implements Gate.
func (g *RolloutGate) ForcedShadow() bool { return g.Breaker.Tripped() }

// RecordShadow reports whether new decisions should be recorded as shadow
// decisions (shadow mode or forced shadow), so they are not enforced after
// a switch to enforcement or a resume.
func (g *RolloutGate) RecordShadow() bool {
	return g.Mode() == config.ModeShadow || g.Breaker.Tripped()
}

// ShadowForRequest reports whether decisions made from this request are
// shadow decisions: shadow mode, forced shadow, or canary mode outside the
// canary buckets.
func (g *RolloutGate) ShadowForRequest(rc *RequestContext) bool {
	if g.RecordShadow() {
		return true
	}
	s := g.settings.Load()
	return s.mode == config.ModeCanary && !g.inCanary(rc, s)
}

// ShadowForKey reports whether a decision on key (made asynchronously, for
// example by a scenario) is a shadow decision. In canary mode the key is
// bucketed with the same salt as requests, so decisions on clients
// outside the canary stay shadow and are not enforced after a promotion.
// For the configured canary_key kind this agrees exactly with request
// bucketing; other kinds are an independent sample of the same size.
func (g *RolloutGate) ShadowForKey(k scoring.Key, t time.Time) bool {
	if g.RecordShadow() {
		return true
	}
	s := g.settings.Load()
	if s.mode != config.ModeCanary {
		return false
	}
	var prefix string
	switch k.Kind {
	case scoring.KeyIP, scoring.KeyPrefix:
		if host, ok := hostOf(k); ok {
			return !g.bucketer.Load().InCanary("ip:"+host, s.percent, t)
		}
		prefix = k.Kind.String() + ":"
	case scoring.KeyCorrelation:
		prefix = "corr:"
	case scoring.KeySession:
		prefix = "session:"
	default:
		prefix = k.Kind.String() + ":"
	}
	return !g.bucketer.Load().InCanary(prefix+k.Val, s.percent, t)
}

// hostOf returns the client that a key for an address, or for the /64 of an IPv6
// host, stands for. A wider network is no client.
func hostOf(k scoring.Key) (host string, ok bool) {
	a, err := netip.ParseAddr(k.Val)
	if k.Kind == scoring.KeyPrefix {
		var p netip.Prefix
		p, err = netip.ParsePrefix(k.Val)
		if a = p.Addr(); p != identity.HostNet(a) {
			return "", false
		}
	}
	return identity.HostName(a), err == nil
}

// ShadowForClient is ShadowForKey for a decision on a correlation key at one
// address: it follows whichever of the two requests are bucketed by.
func (g *RolloutGate) ShadowForClient(a netip.Addr, correlationKey string, t time.Time) bool {
	if g.settings.Load().canaryKey == "correlation" {
		return g.ShadowForKey(scoring.Key{Kind: scoring.KeyCorrelation, Val: correlationKey}, t)
	}
	return g.ShadowForKey(scoring.Key{Kind: scoring.KeyIP, Val: a.Unmap().String()}, t)
}

// visitor returns the addresses that count as one client for the breaker. A home
// connection often has a /56 of IPv6 addresses, and anybody can have a /48, so
// that is one, like an IPv4 address that many people share. It returns none for
// a connection from an internal address, which counts without a limit: this may
// be a load balancer that server.trusted_proxies does not list, and then it is
// the address of everybody.
func visitor(c *identity.Client) netip.Prefix {
	p := identity.HostNet(c.IP)
	switch ip := p.Addr(); {
	case p.Bits() == 64:
		p, _ = ip.Prefix(48)
	case c.IPSource == identity.SourceRemoteAddr && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()):
		return netip.Prefix{}
	}
	return p
}

// Apply implements Gate. Every request passes through it (so the breaker
// sees the total); only enforcing and decoy actions are gated. A panic here
// is recovered by the engine, which fails safe to shadow.
func (g *RolloutGate) Apply(rc *RequestContext, a Action) Action {
	s := g.settings.Load()
	g.Reporter.Request()
	g.prewarm(rc)
	gated := a.Kind.Enforcing() || a.Kind == ActionDecoy
	if !gated {
		g.Breaker.Record(false, "", netip.Prefix{})
		return a
	}
	// Precedence: explicit manual decisions (enforce_in_shadow) win over
	// everything, including allowlists, so an operator can block a
	// compromised client inside an allowlisted range. Then allowlists,
	// stored shadow decisions, shadow mode, canary selection and forced
	// shadow. Allowlists come before shadow decisions, which enforce
	// nothing either, so that allowlisted clients stay out of the breaker's
	// rate and the report.
	allowReason, allowKnown, allowed := "", false, false
	outcomeOf := func(a Action) string {
		if a.EnforceInShadow {
			return OutcomeEnforced
		}
		if !allowKnown { // once per request: a signature's nonce is single use
			allowReason, allowed = g.allowlisted(rc, s)
			allowKnown = true
		}
		switch {
		case allowed:
			return OutcomeAllowlisted
		case a.Shadow || s.mode == config.ModeShadow:
			return OutcomeShadow
		case a.Manual:
			// Operator decisions apply to every client and stay active
			// during forced shadow, at L7 as at the bouncers.
			return OutcomeEnforced
		case s.mode == config.ModeCanary && !g.inCanary(rc, s):
			return OutcomeCanaryExcluded
		case g.Breaker.Tripped():
			return OutcomeForcedShadow
		}
		return OutcomeEnforced
	}
	outcome := outcomeOf(a)
	asked, askedOutcome := a, outcome
	if a.Kind.Enforcing() && outcome != OutcomeEnforced {
		// The strongest action is waived. A weaker one that is not must
		// still apply, or a client would get further by behaving worse.
		for _, alt := range []Action{rc.live, rc.operator, rc.always} {
			if !alt.Kind.Enforcing() || outcomeOf(alt) != OutcomeEnforced {
				continue
			}
			a, outcome = alt, OutcomeEnforced
			rc.Intended, rc.Waived = alt, asked // so that logs pair this outcome with this action
			if a.decisionID != 0 {
				rc.Annotations[annotationDecisionID] = a.decisionID
			}
			break
		}
	}
	rc.Rollout = outcome
	out := a
	out.Shadow = outcome != OutcomeEnforced
	if !a.Kind.Enforcing() {
		g.Breaker.Record(false, "", netip.Prefix{})
		return out
	}
	// The breaker counts the would-be enforcement rate on non-allowlisted
	// traffic, independent of the mode: what enforce mode would block. In
	// enforce mode it is the enforced rate; in canary mode it is an
	// estimate of the rate canary clients experience; in shadow
	// mode it builds the baseline. Because it does not depend on the mode,
	// the 24 hour baseline stays valid across promotions. Stored shadow
	// decisions from an earlier shadow period are never enforced, so they
	// count only while new decisions are themselves shadow decisions.
	// Manual decisions are operator intent, not detection behaviour.
	// Staged feed content is measured apart, for promotion, and never in
	// the live rate (whatever the rollout mode), so the staging judge
	// sees it in shadow mode too and nothing is counted twice.
	// The rate uses the actions asked for, not the one that applied: which
	// fallback applies depends on the mode.
	counts := func(a Action, outcome string) bool {
		return !a.EnforceInShadow && !a.Manual && !a.Staged && outcome != OutcomeAllowlisted && (!a.Shadow || g.RecordShadow())
	}
	would, scenario := counts(asked, askedOutcome), asked.Scenario
	if !would && rc.live.Kind.Enforcing() && counts(rc.live, askedOutcome) {
		would, scenario = true, rc.live.Scenario
	}
	g.Breaker.Record(would, scenario, visitor(&rc.Client))
	// The staging judge adds these to the live rate, so a request that is
	// in that already does not count again.
	if asked.Staged && askedOutcome != OutcomeAllowlisted && !would {
		g.Breaker.RecordStaged(asked.Scenario, visitor(&rc.Client))
	}
	// The report records every detection, whatever the outcome. Manual
	// decisions are not detections, but one may have replaced one.
	switch {
	case !a.EnforceInShadow && !a.Manual:
		g.record(rc, a, outcome, allowReason)
	case !asked.EnforceInShadow && !asked.Manual:
		g.record(rc, asked, askedOutcome, allowReason)
	}
	return out
}

// prewarm starts background crawler verification for clients whose user
// agent claims a verified provider, so the result is cached before it is
// needed.
func (g *RolloutGate) prewarm(rc *RequestContext) {
	if v := g.bots.Load(); v != nil {
		v.Verified(rc.Client.IP, rc.Client.UserAgent)
	}
}

func (g *RolloutGate) allowlisted(rc *RequestContext, s *gateSettings) (string, bool) {
	path := ""
	if rc.Request != nil {
		path = rc.Request.URL.Path
	}
	if r, ok := s.allow.Match(rc.Client, path); ok {
		// Verdicts the store cannot re-derive from the address alone (ASN,
		// user agent from a network) are remembered so bouncers exempt the
		// client too. CIDR matches are re-derived statically, so removing
		// a network takes effect at once; path rules apply to requests,
		// not clients, and stay L7-only.
		if rs := string(r); !strings.HasPrefix(rs, "path ") && !strings.HasPrefix(rs, "cidr ") {
			g.noteDynamic(rc.Client.IP)
		}
		return string(r), true
	}
	if v := g.bots.Load(); v != nil {
		if p, ok := v.Verified(rc.Client.IP, rc.Client.UserAgent); ok {
			g.noteDynamic(rc.Client.IP)
			return "verified crawler " + p, true
		}
	}
	if v := g.wba.Load(); v != nil && rc.Request != nil {
		if origin, err := v.Verify(rc.Request, g.secure(rc)); err == nil {
			g.noteDynamic(rc.Client.IP)
			rc.signed = true
			return "web bot auth " + origin, true
		}
	}
	return "", false
}

// secure reports whether the request arrived over TLS, either directly or
// at a trusted proxy that said so. Only a client address taken from a
// trusted proxy's forwarding header counts (PROXY protocol passes client
// headers through untouched), and only the last X-Forwarded-Proto value,
// the one the nearest proxy appended.
func (g *RolloutGate) secure(rc *RequestContext) bool { return requestSecure(rc) }

func (g *RolloutGate) inCanary(rc *RequestContext, s *gateSettings) bool {
	key := ""
	switch s.canaryKey {
	case "ip":
		if rc.Client.IP.IsValid() {
			key = "ip:" + identity.HostName(rc.Client.IP)
		}
	case "session":
		if g.sessionKey != nil {
			if k := g.sessionKey(rc); k != "" {
				key = "session:" + k
			}
		}
	default: // correlation
		if rc.Client.CorrelationKey != "" && !rc.Client.CommonKey {
			key = "corr:" + rc.Client.CorrelationKey
		}
	}
	if key == "" && rc.Client.IP.IsValid() {
		// Without the configured key, fall back to the IP so the client is
		// still bucketed stably.
		key = "ip:" + identity.HostName(rc.Client.IP)
	}
	if key == "" {
		return false
	}
	return g.bucketer.Load().InCanary(key, s.percent, rc.ReceivedAt)
}

func (g *RolloutGate) record(rc *RequestContext, a Action, outcome, allowReason string) {
	path := ""
	if rc.Request != nil {
		path, _ = scoring.NormalisePath(scoring.RequestPath(rc.Request.URL))
	}
	ua := rc.Client.UserAgent
	if len(ua) > 128 {
		ua = ua[:128]
	}
	g.Reporter.Record(rollout.Observation{
		Time: rc.ReceivedAt, IP: rc.Client.IP, ASN: rc.Client.ASN, ASNOrg: rc.Client.ASNOrg, Path: path, UserAgent: ua,
		Action: a.Kind.String(), Scenario: a.Scenario, Outcome: outcome, Allowlisted: allowReason,
	})
}

// observe records intended and applied actions in logs and metrics, and
// counts clean requests for the false positive estimate.
func (g *RolloutGate) observe(rc *RequestContext) {
	if rc.Intended.Kind.Enforcing() {
		outcome := rc.Rollout
		if outcome == "" {
			outcome = OutcomeShadow
		}
		actionsCounter.Inc(rc.Intended.Kind.String(), rc.Applied.Kind.String(), outcome)
		if !g.decisionLog.allow() {
			return
		}
		g.log.Info("rollout decision",
			"request_id", rc.RequestID,
			"intended", rc.Intended.Kind.String(),
			"applied", rc.Applied.Kind.String(),
			"shadow", rc.Applied.Shadow,
			"outcome", outcome,
			"scenario", rc.Intended.Scenario,
			"reason", rc.Intended.Reason,
			"mode", g.Mode(),
		)
		return
	}
	if rc.Intended.Kind <= ActionLog && rc.Response.Status >= 200 && rc.Response.Status < 400 {
		g.Reporter.Clean(rc.Client.IP, rc.ReceivedAt)
	}
}

// followStore keeps the decision store's enforcement visibility (what
// external bouncers see) in step with the rollout mode and forced shadow,
// and exempts allowlisted IPs and networks from automatic decisions.
func (g *RolloutGate) followStore(s *decision.Store) {
	g.mu.Lock()
	g.store = s
	g.mu.Unlock()
	g.syncStore()
	defer s.Reexempt() // restored decisions meet the current allowlist
	s.SetExempt(func(d decision.Decision) (bool, []string) {
		st := g.settings.Load()
		switch d.Scope {
		case decision.ScopeIP:
			a, err := netip.ParseAddr(d.Value)
			if err != nil {
				return false, nil
			}
			if _, ok := st.allow.Match(identity.Client{IP: a}, ""); ok {
				return true, nil
			}
			// Clients the gate has allowlisted per request (ASN matches,
			// verified crawlers, Web Bot Auth) are exempt too, so bouncers
			// never block what L7 lets through.
			return g.dynamicallyAllowed(a), nil
		case decision.ScopeClient:
			// A user agent rule cannot be told from the value; the gate knows.
			host, _, ok := decision.SplitClient(d.Value)
			switch {
			case !ok:
				return false, nil
			case host.IsSingleIP():
				return g.exempts(identity.Client{IP: host.Addr()}), nil
			}
			// The /64 of an IPv6 host: within an allowlisted network, or
			// with an address that was allowlisted as it made requests.
			in := slices.ContainsFunc(st.allow.Overlapping(host), func(q netip.Prefix) bool { return q.Bits() <= host.Bits() })
			return in || len(g.dynamicIn(host)) > 0, nil
		case decision.ScopeASN:
			n, err := strconv.ParseUint(d.Value, 10, 32)
			if err != nil {
				return false, nil
			}
			_, ok := st.allow.Match(identity.Client{ASN: uint32(n)}, "")
			return ok, nil
		case decision.ScopeCIDR:
			// Bouncers block the CIDR minus the allowlisted networks inside
			// it; a CIDR inside an allowlisted network is wholly exempt.
			p, err := netip.ParsePrefix(d.Value)
			if err != nil {
				return false, nil
			}
			var except []string
			for _, q := range st.allow.Overlapping(p) {
				if q.Bits() <= p.Bits() {
					return true, nil
				}
				except = append(except, q.String())
			}
			known := g.dynamicIn(p)
			if _, host := hostOf(scoring.Key{Kind: scoring.KeyPrefix, Val: p.String()}); host && !p.IsSingleIP() && len(known) > 0 && d.Origin != decision.OriginManual {
				return true, nil // an IPv6 host may come from another address next time
			}
			for _, a := range known {
				except = append(except, netip.PrefixFrom(a, a.BitLen()).String())
			}
			return false, except
		}
		return false, nil
	})
}

// dynamicallyAllowed reports whether ip was recently allowlisted as a
// verified crawler or a Web Bot Auth signer.
func (g *RolloutGate) dynamicallyAllowed(ip netip.Addr) bool {
	g.dynMu.Lock()
	defer g.dynMu.Unlock()
	exp, ok := g.dyn[ip]
	return ok && g.now().Before(exp)
}

// exempts reports whether the client is allowlisted by address, ASN or user
// agent, or was recently as a verified crawler or a Web Bot Auth signer.
func (g *RolloutGate) exempts(c identity.Client) bool {
	if _, ok := g.settings.Load().allow.Match(c, ""); ok {
		return true
	}
	return g.dynamicallyAllowed(c.IP.Unmap())
}

// dynamicIn returns the live dynamically allowlisted addresses inside p.
func (g *RolloutGate) dynamicIn(p netip.Prefix) []netip.Addr {
	now := g.now()
	g.dynMu.Lock()
	defer g.dynMu.Unlock()
	if g.dynOrder == nil {
		g.dynOrder = slices.SortedFunc(maps.Keys(g.dyn), netip.Addr.Compare)
	}
	var out []netip.Addr
	first, _ := slices.BinarySearchFunc(g.dynOrder, p.Masked().Addr(), netip.Addr.Compare)
	for _, a := range g.dynOrder[first:] {
		if !p.Contains(a) {
			break
		}
		if now.Before(g.dyn[a]) {
			out = append(out, a)
		}
	}
	return out
}

// sweepDynamic drops expired dynamic allowlist entries and re-evaluates
// the decisions on them, so they reach bouncers again.
func (g *RolloutGate) sweepDynamic() { g.sweepDynamicAt(g.now()) }

func (g *RolloutGate) sweepDynamicAt(now time.Time) {
	var expired []netip.Addr
	g.dynMu.Lock()
	for a, exp := range g.dyn {
		if !now.Before(exp) {
			delete(g.dyn, a)
			g.dynOrder = nil
			expired = append(expired, a)
		}
	}
	g.dynMu.Unlock()
	g.mu.Lock()
	s := g.store
	g.mu.Unlock()
	if s == nil {
		return
	}
	for _, a := range expired {
		s.ReexemptAddr(a)
	}
}

// noteDynamic remembers an IP the gate allowlisted per request, and
// exempts stored decisions on it from bouncers.
func (g *RolloutGate) noteDynamic(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	now := g.now()
	g.dynMu.RLock()
	exp, known := g.dyn[ip]
	g.dynMu.RUnlock()
	if known && exp.Sub(now) > rememberFor-time.Hour {
		return // refreshed within the last hour: the hot path takes only a read lock
	}
	g.dynMu.Lock()
	_, known = g.dyn[ip]
	if g.dyn == nil {
		g.dyn = map[netip.Addr]time.Time{}
	}
	var evicted netip.Addr
	if len(g.dyn) >= maxRemembered && !known {
		// Evict the entry closest to expiry among a sample, and treat it
		// as lapsed: its decisions reach bouncers again.
		var vexp time.Time
		n := 0
		for k, e := range g.dyn {
			if !evicted.IsValid() || e.Before(vexp) {
				evicted, vexp = k, e
			}
			if n++; n >= 32 {
				break
			}
		}
		delete(g.dyn, evicted)
	}
	if !known && g.dynOrder != nil {
		// Kept in order rather than made again: a new client may be inside a
		// blocked network, which asks for it at once.
		if i, ok := slices.BinarySearchFunc(g.dynOrder, evicted, netip.Addr.Compare); ok && evicted.IsValid() {
			g.dynOrder = slices.Delete(g.dynOrder, i, i+1)
		}
		i, _ := slices.BinarySearchFunc(g.dynOrder, ip, netip.Addr.Compare)
		g.dynOrder = slices.Insert(g.dynOrder, i, ip)
	}
	g.dyn[ip] = now.Add(rememberFor)
	g.dynDirty = true
	g.dynMu.Unlock()
	g.mu.Lock()
	s := g.store
	g.mu.Unlock()
	if s == nil {
		return
	}
	// Re-evaluate on first sight and on each hourly refresh, so decisions
	// added since are exempted too.
	go s.ReexemptAddr(ip)
	if evicted.IsValid() {
		go s.ReexemptAddr(evicted)
	}
}

// Remembered allowlist addresses.
const (
	rememberFor   = 24 * time.Hour
	maxRemembered = 100000
)

// rememberFingerprint identifies the rules remembered verdicts depend on
// (ASNs including the contents of ASN files, user agent rules, crawler
// and Web Bot Auth settings).
func rememberFingerprint(a config.Allowlist) string {
	h := sha256.New()
	b, _ := json.Marshal(struct {
		ASNs       []uint32
		ASNFiles   []string
		UserAgents []config.UAAllow
		Bots       config.VerifiedBots
		WBA        config.WebBotAuth
	}{a.ASNs, a.ASNFiles, a.UserAgents, a.VerifiedBots, a.WebBotAuth})
	h.Write(b)
	for _, f := range a.ASNFiles {
		if c, err := os.ReadFile(f); err == nil { // #nosec G304 -- operator supplied path
			h.Write(c)
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// forgetDynamic clears remembered addresses (after the ASN, user agent,
// crawler or Web Bot Auth configuration changes) and re-evaluates them.
func (g *RolloutGate) forgetDynamic() {
	g.dynMu.Lock()
	old := g.dyn
	g.dyn, g.dynOrder = map[netip.Addr]time.Time{}, nil
	g.dynDirty = true
	g.dynMu.Unlock()
	g.mu.Lock()
	s := g.store
	g.mu.Unlock()
	if s == nil || len(old) == 0 {
		return
	}
	go func() {
		for a := range old {
			s.ReexemptAddr(a)
		}
	}()
}

// syncStore publishes the current mode and breaker state to the store.
// In canary mode bouncers enforce every non-shadow decision. Decisions are
// stored as shadow when their key falls outside the canary (ShadowForKey);
// for IP-scoped decisions that matches L7 exactly only with
// canary_key: ip, as documented.
func (g *RolloutGate) syncStore() {
	g.mu.Lock()
	s := g.store
	g.mu.Unlock()
	if s != nil {
		s.SetEnforcement(g.Mode() == config.ModeShadow, g.Breaker.Tripped())
	}
}

// Resume clears forced shadow by operator action.
func (g *RolloutGate) Resume() bool { return g.Breaker.Resume() }

func (g *RolloutGate) onBreaker(ev rollout.Event) {
	if ev.Tripped {
		mode := g.Mode()
		g.log.Error("automatic rollback: enforcement forced to shadow",
			"reason", ev.Reason, "mode", mode, "window_requests", ev.Rates.WindowTotal, "would_be_rate", ev.Rates.WindowRate,
			"baseline_rate", ev.Rates.BaselineRate)
		observe.DefaultAlerts.Emit(observe.Alert{Time: ev.Time, Name: "rollback_tripped", Severity: "critical", Component: "rollout",
			Message: rollbackMessage(ev.Reason),
			Fields: map[string]any{"mode": mode, "would_be_rate": ev.Rates.WindowRate, "baseline_rate": ev.Rates.BaselineRate,
				"window_requests": ev.Rates.WindowTotal, "canary_percent": g.settings.Load().percent}})
	} else {
		g.log.Warn("enforcement resumed after rollback", "by", ev.By, "tripped_reason", ev.Reason)
		observe.DefaultAlerts.Emit(observe.Alert{Time: ev.Time, Name: "rollback_resumed", Severity: "info", Component: "rollout",
			Message: "Enforcement resumed (" + ev.By + ")", Fields: map[string]any{"by": ev.By}})
	}
	g.save()
	g.syncStore()
}

// restore loads persisted state: a tripped breaker stays tripped across
// restarts.
func (g *RolloutGate) restore(c *config.Config) {
	p, err := rollout.LoadState(g.dataDir)
	if err != nil {
		// It is about to be replaced: keep it for the operator.
		kept := filepath.Join(g.dataDir, rollout.StateFile+".damaged")
		if rerr := os.Rename(filepath.Join(g.dataDir, rollout.StateFile), kept); rerr != nil {
			kept = ""
		}
		g.log.Error("could not read the saved rollout state: if a rollback was active, it no longer is, and the shadow period starts again", "error", err.Error(), "kept_as", kept)
	}
	if p.Breaker.Tripped {
		g.log.Error("rollback is still active from a previous run; enforcement stays in shadow until resumed", "reason", p.Breaker.Reason)
	}
	g.Breaker.Restore(p.Breaker)
	now := g.now()
	g.dynMu.Lock()
	g.dyn, g.dynOrder = map[netip.Addr]time.Time{}, nil
	if p.RememberedFor != rememberFingerprint(c.Allowlist) {
		// The rules the addresses were remembered under have changed
		// since: start again.
		p.Remembered = nil
	}
	for k, exp := range p.Remembered {
		if a, err := netip.ParseAddr(k); err == nil && exp.After(now) && len(g.dyn) < maxRemembered {
			g.dyn[a] = exp
		}
	}
	g.dynMu.Unlock()
	if rep, ok, err := rollout.LoadReport(g.dataDir); err != nil {
		g.log.Warn("could not read the saved rollout report; it starts again from zero", "error", err.Error())
	} else if ok {
		g.Reporter.Seed(rep)
	}
	g.mu.Lock()
	prevMode := p.Mode
	g.persisted = p
	g.mu.Unlock()
	if prevMode != c.Mode || p.ShadowSince.IsZero() {
		g.modeChanged(c)
	}
	g.save()
}

// modeChanged tracks shadow periods and warns when enforcement starts
// before min_shadow_period of shadow data.
func (g *RolloutGate) modeChanged(c *config.Config) {
	now := g.now()
	g.mu.Lock()
	p := g.persisted
	if c.Mode == config.ModeShadow {
		if p.Mode != config.ModeShadow || p.ShadowSince.IsZero() {
			p.ShadowSince, p.ShadowUntil = now, time.Time{}
		}
	} else if p.Mode == config.ModeShadow || p.Mode == "" {
		if !p.ShadowSince.IsZero() && p.ShadowUntil.IsZero() {
			p.ShadowUntil = now
		}
		var had time.Duration
		if !p.ShadowSince.IsZero() {
			had = p.ShadowUntil.Sub(p.ShadowSince)
		}
		if min := c.Rollout.MinShadowPeriod.D(); had < min {
			g.log.Warn("enforcement enabled before the recommended shadow period",
				"mode", c.Mode, "shadow_observed", had.Round(time.Minute).String(), "min_shadow_period", min.String())
		}
	}
	p.Mode = c.Mode
	g.persisted = p
	g.mu.Unlock()
	g.save()
}

func (g *RolloutGate) save() {
	if !g.persist {
		return
	}
	g.dynMu.Lock()
	rem := make(map[string]time.Time, len(g.dyn))
	for a, exp := range g.dyn {
		rem[a.String()] = exp
	}
	g.dynDirty = false
	g.dynMu.Unlock()
	g.mu.Lock()
	p := g.persisted
	p.Breaker = g.Breaker.State()
	p.Remembered = rem
	p.RememberedFor = g.allowRules
	p.UpdatedAt = g.now()
	g.persisted = p
	g.mu.Unlock()
	if err := rollout.SaveState(g.dataDir, p); err != nil && g.limiter.Allow("save-state") {
		g.log.Warn("could not save rollout state", "error", err.Error())
	}
}

// loop evaluates the breaker every few seconds, applies resume requests
// and saves the report every minute.
func (g *RolloutGate) loop(ctx context.Context) {
	t := time.NewTicker(evalInterval)
	defer t.Stop()
	lastSave := g.now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.tick(&lastSave)
		}
	}
}

// evalInterval is how often the breaker is evaluated.
const evalInterval = 5 * time.Second

func (g *RolloutGate) tick(lastSave *time.Time) {
	g.sweepDynamic()
	g.dynMu.Lock()
	dirty := g.dynDirty
	g.dynMu.Unlock()
	if dirty && g.persist {
		g.save()
	}
	if g.persist && rollout.TakeResume(g.dataDir) {
		if g.Resume() {
			g.log.Warn("forced shadow cleared by operator")
		} else {
			g.log.Info("resume requested but the rollback breaker is not tripped")
		}
	}
	g.Breaker.Evaluate(g.Mode() != config.ModeShadow)
	if g.persist && g.now().Sub(*lastSave) >= time.Minute {
		*lastSave = g.now()
		if err := g.Reporter.Save(g.dataDir, g.now()); err != nil && g.limiter.Allow("save-report") {
			g.log.Warn("could not save rollout report", "error", err.Error())
		}
	}
}

// NoteScenarioUpdate tells the breaker which scenarios an update added or
// changed.
func (g *RolloutGate) NoteScenarioUpdate(source string, names []string) {
	g.Breaker.NoteUpdate(source, names)
}

// Close stops background work and saves state.
func (g *RolloutGate) Close(ctx context.Context) error {
	gateMu.Lock()
	delete(gateInstances, g)
	gateMu.Unlock()
	g.cancel()
	done := make(chan struct{})
	go func() { g.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if g.persist {
		g.save()
		if err := g.Reporter.Save(g.dataDir, g.now()); err != nil {
			g.log.Warn("could not save rollout report", "error", err.Error())
		}
	}
	return nil
}

func (g *RolloutGate) registerMetrics() {
	gateMu.Lock()
	gateInstances[g] = struct{}{}
	gateMu.Unlock()
	gateMetricsOnce.Do(func() {
		reg := observe.Default
		actionsCounter = reg.Counter("bindii_actions_total", "Requests with an enforcing intended action, by intended action, applied action and rollout outcome.", "intended", "applied", "outcome")
		reg.GaugeFunc("bindii_rollback_active", "1 while automatic rollback forces shadow mode.", nil, func() []observe.Sample {
			v := 0.0
			gateMu.Lock()
			for g := range gateInstances {
				if g.Breaker.Tripped() {
					v = 1
				}
			}
			gateMu.Unlock()
			return []observe.Sample{{Value: v}}
		})
		reg.GaugeFunc("bindii_rollout_mode", "Configured rollout mode (1 for the active mode).", []string{"mode"}, func() []observe.Sample {
			active := map[string]bool{}
			gateMu.Lock()
			for g := range gateInstances {
				active[g.Mode()] = true
			}
			gateMu.Unlock()
			out := make([]observe.Sample, 0, 3)
			for _, m := range []string{config.ModeShadow, config.ModeCanary, config.ModeEnforce} {
				v := 0.0
				if active[m] {
					v = 1
				}
				out = append(out, observe.Sample{Labels: []string{m}, Value: v})
			}
			return out
		})
	})
}

// wireGate connects the gate to the services whose decisions it governs.
func wireGate(g *RolloutGate, d *DeceptionService, score *ScoringService, scen *ScenarioService) {
	d.SetGate(g)
	signed := g.signed
	d.streams.signed.Store(&signed)
	g.followStore(d.DecisionStore())
	if score != nil {
		g.sessionKey = func(rc *RequestContext) string {
			return score.Engine.SessionKey(sessionToken(rc.Request, score.cookie.Load()))
		}
		exempts := g.exempts
		score.Stage.exempt.Store(&exempts)
	}
	if scen != nil {
		scen.OnUpdate(g.NoteScenarioUpdate)
	}
}

// WireGate is wireGate for the embeddable middleware.
func WireGate(g *RolloutGate, d *DeceptionService, score *ScoringService, scen *ScenarioService) {
	wireGate(g, d, score, scen)
}

// decisionLogRate bounds "rollout decision" log lines per second. Lines
// beyond it are counted and reported in a summary line; metrics count
// every decision.
const decisionLogRate = 50

// logSampler is a per-second log line budget.
type logSampler struct {
	mu         sync.Mutex
	now        func() time.Time
	rate       int
	sec        int64
	n          int
	suppressed uint64
	log        func(suppressed uint64)
}

func newLogSampler(rate int, now func() time.Time) *logSampler {
	return &logSampler{rate: rate, now: now}
}

// allow reports whether a line may be logged now.
func (l *logSampler) allow() bool {
	sec := l.now().Unix()
	l.mu.Lock()
	if sec != l.sec {
		dropped := l.suppressed
		l.sec, l.n, l.suppressed = sec, 0, 0
		cb := l.log
		l.mu.Unlock()
		if dropped > 0 && cb != nil {
			cb(dropped)
		}
		l.mu.Lock()
	}
	ok := l.n < l.rate
	if ok {
		l.n++
	} else {
		l.suppressed++
	}
	l.mu.Unlock()
	return ok
}
