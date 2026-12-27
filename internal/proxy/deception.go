package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// annotationDecoy marks a request that hit a decoy; the scoring event
// builder reads it.
const annotationDecoy = "decoy"

// DeceptionService wires decoys, canaries, the tarpit and uniform
// responses into the pipeline. It also runs the decision lookup stage that
// applies stored decisions (decoy, canary, scenario, scoring, feed and
// manual) to requests.
type DeceptionService struct {
	probeMu     sync.Mutex
	probed      map[string]string // decoy Key -> reason, decoys the upstream serves
	clear       map[string]bool   // decoys probed clear (safe to enable)
	ctx         context.Context
	decoyFilter func([]*deception.Decoy) []*deception.Decoy
	decoyCfg    []*deception.Decoy
	probeOn     bool
	known       *knownEndpoints // is told what the upstreams have
	streams     *streams        // that are open
	upstreams   string          // the upstreams probed and clear are for (see upstreamsOf)
	stopProbe   func()          // ends the latest probe, whose results do not count then
	apps        map[site]appState
	cfg         *config.Config
	watch       map[string]*decoyWatch          // by decoy key; see recheck
	pages       atomic.Pointer[map[pageAt]bool] // replaced as a whole
	// These are the constants of these names, but in tests.
	recheckEvery, probeRetry, appSettles, appStarts time.Duration
	// sessionKey hashes the request's session token (set by FeedScoring).
	sessionKey func(*RequestContext) string
	// shared reports whether visitors who had no part in what the given
	// addresses did have the same fingerprint (set by UseIdentity).
	shared func(key string, took []netip.Addr) bool
	// common reports a fingerprint that many have now (set by UseIdentity).
	common func(key string) bool
	// onAbort receives tarpit early disconnects (fed into scoring).
	onAbort func(deception.Hit)
	Svc     *deception.Service
	store   atomic.Pointer[StoreBackend]
	log     *slog.Logger
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mode    atomicString
	enabled atomicBoolPtr
	// gate, when set, decides whether new decisions are shadow decisions
	// (shadow mode or forced shadow).
	gate atomic.Pointer[RolloutGate]
	// chal serves the challenge page for challenge actions.
	chal atomic.Pointer[Challenger]
	// feedShadow reports whether a feed scenario file belongs to a feed in
	// staging.
	feedShadow atomic.Pointer[func(file string) bool]
	// feedStaged reports whether a feed decision's scenario belongs to a
	// feed in staging.
	feedStaged atomic.Pointer[func(scenario string) bool]
	// feedSourceOf maps a feed scenario file to its source.
	feedSourceOf atomic.Pointer[func(file string) string]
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
	store := NewMemoryDecisions(cfg.DecisionAPI.MaxDecisions)
	d := &DeceptionService{Svc: svc, log: log.With("component", "deception"),
		probed: map[string]string{}, clear: map[string]bool{}, decoyCfg: decoys, probeOn: probeOn, known: pipeline.known, streams: &pipeline.streams, upstreams: upstreamsOf(cfg),
		cfg: cfg, watch: map[string]*decoyWatch{}, recheckEvery: recheckEvery, probeRetry: probeRetry, appSettles: appSettles, appStarts: appStarts, stopProbe: func() {}}
	d.store.Store(store)
	d.rebuild()
	d.mode.Store(cfg.Mode)
	d.enabled.Store(cfg.Deception.Enabled)
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.ctx = ctx
	d.wg.Add(1)
	go func() { defer d.wg.Done(); d.sweep(ctx) }()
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
	pipeline.AddObserverFirst(ObserverFunc(d.checkKeptBody)) // scoring is to know
	pipeline.SetDecoyResponder(d.serveDecoy)
	pipeline.SetResponder(ActionTarpit, d.respondTarpit)
	pipeline.SetResponder(ActionBlock, d.respondGeneric(http.StatusForbidden))
	// Without a challenger (SetChallenger), a challenge is answered like a
	// block.
	pipeline.SetResponder(ActionChallenge, d.respondChallenge)
	pipeline.SetFailClosedResponder(d.respondGeneric(http.StatusServiceUnavailable))
	return d, nil
}

// UseDecisionStore replaces the in-memory decision store (the server uses
// the persistent one). Call it before serving.
func (d *DeceptionService) UseDecisionStore(s *decision.Store) {
	d.store.Store(&StoreBackend{Store: s})
}

// DecisionStore returns the decision store.
func (d *DeceptionService) DecisionStore() *decision.Store { return d.store.Load().Store }

// Decisions returns the decision backend.
func (d *DeceptionService) Decisions() DecisionBackend { return d.store.Load() }

// sweep removes expired decisions every second, and ends the open streams of
// clients that are held.
func (d *DeceptionService) sweep(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			d.store.Load().Store.Sweep()
			d.endStreams(now)
		}
	}
}

// site is what an upstream has under a name, or without one, under its own
// address.
type site struct {
	upstream, host string
	// pages is whether nothing counts but a page that is there. The address of
	// a server whose name is known may lead there, whatever the path.
	pages bool
}

// sites returns where requests may go, and the routes to each. A route that
// passes on the name that was asked for can lead to several: that of the route,
// those in the settings, and those that visitors have asked for. The latter are
// apart, because a visitor may ask for anything.
func sites(cfg *config.Config, asked []string) (own, visited []site, to map[site][]config.Route) {
	to = map[site][]config.Route{}
	names := slices.Concat(cfg.TLS.ACME.Domains, cfg.Allowlist.WebBotAuth.Authorities)
	routes := effectiveRoutes(cfg.Proxy.Routes, cfg.Upstream.URL, cfg.Upstream.PreserveHost)
	add := func(all []site, s site, r config.Route) []site {
		if to[s] == nil {
			all = append(all, s)
		}
		to[s] = append(to[s], r)
		return all
	}
	for _, r := range routes {
		if name, wildcard := routeHost(r); !r.PreserveHost {
			own = add(own, site{upstream: r.Upstream}, r)
			continue
		} else if name != "" && !wildcard {
			own = add(own, site{upstream: r.Upstream, host: name}, r)
			continue
		}
		var known []site
		for _, n := range names {
			if s := (site{upstream: r.Upstream, host: strings.ToLower(n)}); !strings.HasPrefix(n, "*") && leadsTo(routes, r, n) && !slices.Contains(known, s) {
				known = append(known, s)
			}
		}
		own = add(own, site{upstream: r.Upstream, pages: len(known) > 0}, r)
		for _, s := range known {
			own = add(own, s, r)
		}
		for _, n := range asked {
			s := site{upstream: r.Upstream, host: strings.ToLower(n)}
			if leadsTo(routes, r, n) && to[s] == nil {
				s.pages = true
				visited = add(visited, s, r)
			}
		}
	}
	return own, visited, to
}

// leadsTo reports whether requests for a name may take a route, and are not all
// taken by another one, whose host fits the name more closely.
func leadsTo(routes []config.Route, r config.Route, name string) bool {
	name = hostName(hostOnly(name))
	fit := func(r config.Route) int { // see Router.match
		switch host, wildcard := routeHost(r); {
		case host == "":
			return 1
		case wildcard && strings.HasSuffix(name, host):
			return 1 + len(host)
		case !wildcard && host == name:
			return 2 + len(host)
		}
		return 0
	}
	own := fit(r)
	return own > 0 && !slices.ContainsFunc(routes, func(o config.Route) bool { return fit(o) > own && prefixMatch(r.PathPrefix, o.PathPrefix) })
}

// probeAll probes every site that requests may go to (see sites). A decoy is
// clear only when it is on all of them; served on any wins. What an upstream has
// is noted in known. pages are the names, of those that visitors have asked for,
// under which there is a page where a decoy is. answers has those of the sites
// that are sure to be there.
func probeAll(ctx context.Context, cfg *config.Config, asked []string, decoys []*deception.Decoy, known *knownEndpoints, log *slog.Logger) (served map[string]string, clear map[string]bool, pages map[string][]string, pending int, answers map[site]deception.ProbeResult) {
	own, visited, routes := sites(cfg, asked)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	served = map[string]string{}
	clear = map[string]bool{}
	answers = map[site]deception.ProbeResult{}
	votes := map[string]int{}
	quiet := slog.New(slog.DiscardHandler) // where it has no effect that a site answers everything alike, or not at all
	for _, s := range own {
		siteLog := log
		if s.pages {
			siteLog = quiet
		}
		res := deception.ProbeUpstream(ctx, s.upstream, s.host, decoys, nil, siteLog)
		answers[s] = res
		for k, v := range res.Served {
			if !s.pages || v != deception.ReasonCatchAll {
				served[k] = v
			}
		}
		for _, dc := range decoys {
			path := deception.NormalisePath(dc.Path)
			for _, m := range append([]string{http.MethodGet}, dc.Methods...) {
				if res.Served[dc.Key()] != deception.ReasonServes(m, path) {
					continue
				}
				for _, r := range routes[s] {
					if prefixMatch(path, r.PathPrefix) {
						known.add(routeLabel(r), m, path)
					}
				}
			}
			if k := dc.Key(); res.Clear[k] || s.pages {
				votes[k]++
			}
		}
	}
	for _, dc := range decoys {
		k := dc.Key()
		if _, s := served[k]; s {
			continue
		}
		if votes[k] == len(own) {
			clear[k] = true
		} else {
			pending++
		}
	}
	// These come last, so that a name that takes long holds up nothing else.
	pages = map[string][]string{}
	for _, s := range visited {
		res := deception.ProbeUpstream(ctx, s.upstream, s.host, decoys, nil, quiet)
		for k, v := range res.Served {
			if v != deception.ReasonCatchAll && !res.Forbidden[k] {
				pages[k] = append(pages[k], hostName(hostOnly(s.host)))
			}
		}
	}
	return served, clear, pages, pending, answers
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
	d.Svc.SetDecoys(decoys, off) // under the lock, so the latest list wins
	d.probeMu.Unlock()
}

// applyProbe replaces the results for the probed decoys (a decoy that now
// answers 404 is re-enabled; one that now serves content is disabled).
// It reports false, and changes nothing, when another probe has replaced
// this one, whose context has ended then.
func (d *DeceptionService) applyProbe(ctx context.Context, decoys []*deception.Decoy, served map[string]string, clear map[string]bool) bool {
	d.probeMu.Lock()
	if ctx.Err() != nil {
		d.probeMu.Unlock()
		return false
	}
	for _, dc := range decoys {
		k := dc.Key()
		d.watch[k] = &decoyWatch{checked: time.Now()}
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
	return true
}

// upstreamsOf identifies the sites probe results are for.
func upstreamsOf(cfg *config.Config) string {
	var us []string
	own, _, _ := sites(cfg, nil)
	for _, s := range own {
		us = append(us, s.upstream+" "+s.host)
	}
	slices.Sort(us)
	return strings.Join(us, "\n")
}

const (
	// probeRetry is when to try again first if the upstream was not there.
	probeRetry = 10 * time.Second
	// appSettles is how long to give an application that has just come up. Many
	// servers answer everything with 404 until the application in them is ready,
	// and then have a page where a decoy would be.
	appSettles = 2 * time.Minute
	// appStarts is how long an application may answer everything alike before
	// that is taken for the way it is, and not for a page that asks to wait.
	appStarts = 10 * time.Minute
)

// appState is what the probes know about the application of a site.
type appState struct {
	away    bool      // it was not ready the last time
	alike   time.Time // since when it answers everything alike
	settled time.Time // when it will have had time to get ready since it came up
}

// noteApps records what a probe has found. came reports that an application has
// just come up, so that its answers do not count yet, and waits that one may be
// about to: it has a page that asks to wait, perhaps. The caller holds probeMu.
func (d *DeceptionService) noteApps(answers map[site]deception.ProbeResult, now time.Time) (came, waits bool) {
	apps := make(map[site]appState, len(answers))
	for s, res := range answers {
		if s.pages {
			continue // what it answers without a name says nothing
		}
		before := d.apps[s]
		var a appState
		switch {
		case res.Silent:
			a.away = true
		case res.Alike:
			if a.alike = before.alike; a.alike.IsZero() {
				a.alike = now
			}
			a.away = now.Sub(a.alike) < d.appStarts
			waits = waits || a.away
		case before.away:
			a.settled, came = now.Add(d.appSettles), true
		}
		apps[s] = a
	}
	d.apps = apps
	return came, waits
}

// settle waits until every application that has come up has had time to get
// ready. It looks after them meanwhile: one that goes away again is about to need
// that time once more, and another may come up.
func (d *DeceptionService) settle(ctx context.Context, own []site) {
	for {
		var wait time.Duration
		var watched []site
		d.probeMu.Lock()
		for _, s := range own {
			left := time.Until(d.apps[s].settled)
			if wait = max(wait, left); left > 0 || d.apps[s].away {
				watched = append(watched, s)
			}
		}
		wait = min(wait, d.probeRetry)
		d.probeMu.Unlock()
		if wait <= 0 || !sleep(ctx, wait) {
			return
		}
		for _, s := range watched {
			res := deception.ProbeUpstream(ctx, s.upstream, s.host, nil, nil, slog.New(slog.DiscardHandler))
			d.probeMu.Lock()
			switch a := d.apps[s]; {
			case ctx.Err() != nil:
			case res.Silent || res.Alike:
				a.away, a.settled = true, time.Time{}
				d.apps[s] = a
			case a.away:
				d.apps[s] = appState{settled: time.Now().Add(d.appSettles)}
			}
			d.probeMu.Unlock()
		}
	}
}

// sleep reports whether ctx has not ended meanwhile.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
	return ctx.Err() == nil
}

// startProbe probes the current decoys in the background, retrying with
// backoff while any result is inconclusive. It takes the place of a probe that
// is still running or waiting.
func (d *DeceptionService) startProbe(ctx context.Context, cfg *config.Config) {
	cp := *cfg
	own, _, _ := sites(&cp, nil)
	ctx, stop := context.WithCancel(ctx)
	d.probeMu.Lock()
	d.stopProbe()
	d.stopProbe = stop
	d.probeMu.Unlock()
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer stop()
		log, factor := d.log, time.Duration(1)
		for {
			d.settle(ctx, own)
			d.probeMu.Lock()
			decoys := d.decoyCfg
			d.probeMu.Unlock()
			served, clear, _, pending, answers := probeAll(ctx, &cp, nil, decoys, d.known, log)
			d.probeMu.Lock()
			if ctx.Err() != nil {
				d.probeMu.Unlock()
				return
			}
			came, waits := d.noteApps(answers, time.Now()) // known to the next probe, too
			settles, retry := d.appSettles, d.probeRetry
			d.probeMu.Unlock()
			if came {
				d.log.Info("the upstream has just come up; decoys stay disabled until it has had time to get ready", "wait", settles.String())
				log, factor = d.log, 1
				continue
			}
			if !d.applyProbe(ctx, decoys, served, clear) {
				return
			}
			if pending == 0 && !waits {
				d.log.Info("decoy conflict check completed", "disabled", len(served), "enabled", len(clear))
				return
			}
			if waits {
				log = slog.New(slog.DiscardHandler) // it has been said
			}
			if !sleep(ctx, min(factor*retry, 10*time.Minute)) {
				return
			}
			factor = min(factor*2, 64)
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
	if us := upstreamsOf(cfg); us != d.upstreams {
		// What was clear on the old upstream may be a real page on this one.
		d.upstreams, d.probed, d.clear = us, map[string]string{}, map[string]bool{}
		d.known.forget()
		d.stopProbe() // its results are for the old one
		clear(d.watch)
		d.pages.Store(nil)
	}
	d.cfg = cfg
	unknown := false
	for _, dc := range decoys {
		_, served := d.probed[dc.Key()]
		unknown = unknown || !served && !d.clear[dc.Key()]
	}
	d.decoyCfg = decoys
	d.probeMu.Unlock()
	d.rebuild()
	if unknown && d.probeOn && cfg.Deception.Enabled && d.ctx != nil {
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
	if h.Kind == deception.HitDecoy {
		d.recheck(h)
	}
	kind, ok := ParseActionKind(h.Action)
	if !ok || kind == ActionLog || h.Duration <= 0 {
		return
	}
	exp := h.Time.Add(h.Duration)
	var from []netip.Addr
	for _, k := range h.Keys {
		if a, err := netip.ParseAddr(k.Val); err == nil && k.Kind == scoring.KeyIP {
			from = append(from, a)
		}
	}
	if part, ok := partOf(h.Keys); ok {
		for _, a := range from {
			d.Decisions().Put(DecisionRecord{Key: part, Address: a, Action: kind, Reason: string(h.Kind), Scenario: decoyScenario, Origin: "decoy", Expires: exp, Shadow: h.Shadow})
		}
		return
	}
	for _, k := range h.Keys {
		switch k.Kind {
		case scoring.KeyIP:
			d.Decisions().Put(DecisionRecord{Key: k, Action: kind, Reason: string(h.Kind), Scenario: decoyScenario, Origin: "decoy", Expires: exp, Shadow: h.Shadow})
		case scoring.KeyCorrelation:
			// An IPv6 host has many addresses, and is held at all of them.
			for _, a := range from {
				if !identity.HostNet(a).IsSingleIP() {
					d.Decisions().Put(DecisionRecord{Key: k, Address: a, Action: kind, Reason: string(h.Kind), Scenario: decoyScenario, Origin: "decoy", Expires: exp, Shadow: h.Shadow})
				}
			}
			// A fingerprint can be imitated, and one that several visitors
			// have is not common yet. Other addresses that have it are asked
			// to pass a challenge, for a short time, and not even that if
			// some are known to visit.
			if d.shared != nil && d.shared(k.Val, from) {
				continue
			}
			ck, cexp := min(kind, ActionChallenge), exp
			if lim := h.Time.Add(correlationDecisionMax); cexp.After(lim) {
				cexp = lim
			}
			d.Decisions().Put(DecisionRecord{Key: k, Action: ck, Reason: string(h.Kind), Scenario: decoyScenario, Origin: "decoy", Expires: cexp, Shadow: h.Shadow})
		}
	}
}

// partAt returns the address of a match by address that is for some of its
// requests only.
func partAt(m scenario.Match) (netip.Addr, bool) {
	if _, host := hostOf(m.Key); m.Part == "" || !host {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(m.ClientIP)
	return a, err == nil
}

// Matched implements MatchSink: scenario matches become decisions. If the
// scenario tells the addresses that took part from others with the same
// fingerprint, the fingerprint is decided on at each of the former, and the
// latter get the milder action, or none if some are known to visit. Others
// at an address that took part, with other browsers, are left alone. A
// decision is added synchronously, on the scenario worker, after the
// observability sink (prepended) has seen the match; its campaign
// accounting relies on that order to count each match once.
func (d *DeceptionService) Matched(m scenario.Match) {
	kind, ok := ParseActionKind(m.Action)
	if !ok || kind == ActionLog || m.Duration <= 0 || m.Key.Val == "" {
		return
	}
	origin, reason, staged := "scenario", "scenario", false
	if m.Origin == "feed" {
		// Feed scenario matches are feed decisions (evicted first, and the
		// rollback breaker attributes them to the feed); a feed in staging
		// records them as shadow decisions.
		origin = "feed"
		if f := d.feedShadow.Load(); f != nil {
			staged = (*f)(m.Source)
		}
		// The reason names the feed source, so its decisions can be found
		// by source (removal, start-up sweep).
		if f := d.feedSourceOf.Load(); f != nil {
			if src := (*f)(m.Source); src != "" {
				reason = FeedReasonPrefix + src
			}
		}
	}
	rec := DecisionRecord{Key: m.Key, Action: kind, Reason: reason, Scenario: m.Scenario, Origin: origin, Expires: m.Time.Add(m.Duration)}
	if at, ok := partAt(m); ok {
		rec.Key, rec.Address = partKey(m.Part), at
	}
	shadow := func(at netip.Addr) bool {
		switch g := d.gate.Load(); {
		case g == nil:
			return d.shadow() || staged
		case at.IsValid():
			return g.ShadowForClient(at, m.Key.Val, m.Time) || staged
		default:
			return g.ShadowForKey(m.Key, m.Time) || staged
		}
	}
	if m.Others == "" {
		rec.Shadow = shadow(netip.Addr{})
		d.Decisions().Put(rec)
		return
	}
	for _, a := range m.From {
		r := rec
		r.Address, r.Shadow = a, shadow(a)
		d.Decisions().Put(r)
	}
	others, ok := ParseActionKind(m.Others)
	if !ok || others <= ActionLog {
		return
	}
	// Whoever asks for more than a challenge wants every address held.
	if others == ActionChallenge && d.shared != nil && d.shared(m.Key.Val, m.Took) {
		return
	}
	rec.Action, rec.Shadow = others, shadow(netip.Addr{})
	d.Decisions().Put(rec)
}

// SetChallenger enables the challenge page.
func (d *DeceptionService) SetChallenger(c *Challenger) { d.chal.Store(c) }

// respondChallenge serves the proof-of-work page, or the block response
// when no challenger is configured.
func (d *DeceptionService) respondChallenge(w http.ResponseWriter, r *http.Request, rc *RequestContext) {
	if c := d.chal.Load(); c != nil {
		d.Svc.Jitter(r.Context())
		c.ServeChallenge(w, r, rc.Client)
		return
	}
	d.respondGeneric(http.StatusForbidden)(w, r, rc)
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

// respondGeneric returns the responder for a block. With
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
	keys := d.clientKeys(rc.Client)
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
	// They are left out of the lookup, not ignored after it, or they would
	// hide weaker decisions that do apply.
	var skip decision.Skip
	if !enabled {
		skip.Origin = decision.OriginDecoy
	}
	rec, ok := d.Decisions().Lookup(rc.Client, session, rc.ReceivedAt, skip)
	if ok && rec.Action == ActionChallenge && !rec.Shadow {
		if c := d.chal.Load(); c != nil && c.Passed(r, rc.Client) {
			// A solved challenge satisfies challenge decisions only: look
			// again without them, so a block or tarpit still applies.
			rc.Annotations[annotationChallengePassed] = true
			skip.Action = ActionChallenge.String()
			rec, ok = d.Decisions().Lookup(rc.Client, session, rc.ReceivedAt, skip)
		}
	}
	if ok && rec.Action == ActionLog && !rec.Shadow {
		// Log decisions pass through; the match is recorded.
		rc.Annotations[annotationDecisionID] = rec.ID
		rc.Annotations[annotationDecisionLog] = rec.Scenario
	}
	if ok && rec.Action > ActionLog {
		if !rec.Shadow {
			rc.Annotations[annotationDecisionID] = rec.ID
			if rec.Always != nil {
				rc.always = rec.Always.action()
			}
			return rec.action(), nil
		}
		// A shadow decision is only reported; decoys and canary checks
		// still run, so deception keeps working in shadow mode and after
		// a switch to enforce.
		shadowRec = &rec
	}
	if !enabled {
		if shadowRec != nil {
			return d.shadowAction(shadowRec), nil
		}
		return Action{}, nil
	}
	parts := []string{r.URL.RawQuery, scoring.RequestPath(r.URL)}
	for _, vs := range r.Header {
		parts = append(parts, vs...)
	}
	// Basic authentication is base64: a planted password (the one in the
	// decoy .git/config, say) shows only once it is decoded.
	if user, password, ok := r.BasicAuth(); ok {
		parts = append(parts, user, password)
	}
	if len(rc.bodyPrefix) > 0 {
		parts = append(parts, string(scoring.Text(rc.bodyPrefix, r.Header.Get("Content-Type"))))
	}
	if d.presentsCanary(rc, keys, parts...) {
		return d.hitAction("canary_reuse"), nil
	}
	if dec := d.Svc.Match(r); dec != nil && !d.hasPage(dec, r.Host) {
		rc.Annotations[annotationDecoy] = true
		rc.Annotations[annotationDecoyRef] = dec
		// Serving decoy content is not blocking anyone, so it happens in
		// shadow mode too (unless shadow_serve_decoys is off).
		return Action{Kind: ActionDecoy, Reason: "decoy_hit", Scenario: decoyScenario}, nil
	}
	if shadowRec != nil {
		return d.shadowAction(shadowRec), nil
	}
	return Action{}, nil
}

// presentsCanary reports, and records, that a request holds a canary that was
// given to another client.
func (d *DeceptionService) presentsCanary(rc *RequestContext, keys []scoring.Key, parts ...string) bool {
	// An attacker paging through the fake MCP cursor it was given is still
	// the same client, not a new one.
	own := func(c deception.Canary) bool { return d.Svc.Canaries.Own(c, keys) }
	c, ok := d.Svc.CheckCanaries(own, parts...)
	if !ok {
		return false
	}
	shadow := d.shadow()
	if g := d.gate.Load(); g != nil {
		shadow = g.ShadowForRequest(rc)
	}
	d.Svc.RecordCanaryReuse(c, keys, rc.Request, shadow)
	rc.Annotations[annotationDecoy] = true
	return true
}

// checkKeptBody looks for canaries in a body without a length, which the stage
// could not see. That request has got through; the next one does not.
func (d *DeceptionService) checkKeptBody(rc *RequestContext) {
	if rc.late == nil || len(rc.bodyPrefix) == 0 || !d.enabled.Load() || rc.Annotations[annotationDecoy] != nil {
		return
	}
	if !d.presentsCanary(rc, d.clientKeys(rc.Client), string(scoring.Text(rc.bodyPrefix, rc.Request.Header.Get("Content-Type")))) {
		return
	}
	if ev, ok := rc.Annotations[annotationEvent].(*scoring.Event); ok {
		ev.Decoy = true
	}
}

// shadowAction reports a shadow decision; feed decisions of a feed in
// staging are marked so the breaker can judge the feed before promotion.
func (d *DeceptionService) shadowAction(rec *DecisionRecord) Action {
	a := Action{Kind: rec.Action, Reason: rec.Reason, Scenario: rec.Scenario, Shadow: true}
	if rec.Origin == "feed" {
		if f := d.feedStaged.Load(); f != nil && (*f)(rec.Scenario) {
			a.Staged = true
		}
	}
	return a
}

// annotationSession carries the hashed session key for decision lookups.
const annotationSession = "session.key"

// annotationDecisionID carries the ID of the stored decision applied to
// the request.
const annotationDecisionID = "decision.id"

// annotationDecisionLog marks a request that matched a stored log
// decision (its value is the scenario).
const annotationDecisionLog = "decision.log"

// annotationChallengePassed marks a request with a valid challenge pass.
const annotationChallengePassed = "challenge.passed"

// correlationDecisionMax caps decoy decisions made on a correlation key.
const correlationDecisionMax = time.Hour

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
	return Action{Kind: kind, Reason: reason, Scenario: decoyScenario}
}

// NeedsBody lets canaries in request bodies be detected.
func (s *deceptionStage) NeedsBody() bool { return s.d.enabled.Load() }

const annotationDecoyRef = "decoy.ref"

// clientKeys returns what a hit is recorded for. What an allowlisted client
// does says nothing about others with its fingerprint.
func (d *DeceptionService) clientKeys(c identity.Client) []scoring.Key {
	if g := d.gate.Load(); g != nil && g.exempts(c) {
		c.CorrelationKey = ""
	}
	return ClientKeys(c, "")
}

// serveDecoy is the responder for ActionDecoy.
func (d *DeceptionService) serveDecoy(w http.ResponseWriter, r *http.Request, rc *RequestContext, shadow bool, next http.Handler) {
	dec, _ := rc.Annotations[annotationDecoyRef].(*deception.Decoy)
	if dec == nil {
		writeGeneric(w, http.StatusNotFound)
		return
	}
	d.Svc.ServeDecoy(w, r, dec, d.clientKeys(rc.Client), shadow, next)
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

// UseIdentity lets decisions on a fingerprint spare the visitors who have it
// too. Call it before serving.
func (d *DeceptionService) UseIdentity(s *IdentityService) {
	d.shared, d.common = s.SharedWithOthers, s.corr.Common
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
