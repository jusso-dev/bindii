package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/admin"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// AdminBackend implements admin.Backend over a running Server.
type AdminBackend struct {
	s       *Server
	Commit  string
	started time.Time
	rec     *activity
}

// NewAdminBackend returns the Admin API backend for s. It registers an
// observer that records detections for the dashboard and the 24 hour
// counters. Run follows decision changes until its context ends.
func NewAdminBackend(s *Server, commit string) *AdminBackend {
	b := &AdminBackend{s: s, Commit: commit, started: time.Now(), rec: newActivity(time.Now)}
	s.engine.AddObserver(ObserverFunc(b.rec.observe))
	s.decep.Svc.AddSink(b.rec.onHit)
	return b
}

// Run forwards decision additions and removals to dashboard subscribers
// until ctx ends.
func (b *AdminBackend) Run(ctx context.Context) {
	for ctx.Err() == nil {
		store := b.Decisions()
		if store == nil {
			return
		}
		ch, err := store.Stream(ctx, store.Cursor(), decision.Filter{IncludeShadow: true})
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				continue
			}
		}
		for d := range ch {
			b.rec.onDelta(d)
		}
	}
}

var _ admin.Backend = (*AdminBackend)(nil)

// Decisions implements admin.Backend.
func (b *AdminBackend) Decisions() *decision.Store { return b.s.decep.DecisionStore() }

// Passed implements admin.Backend.
func (b *AdminBackend) Passed(d decision.Decision) bool {
	host, _, ok := decision.SplitClient(d.Value)
	switch d.Scope {
	case decision.ScopeIP:
		a, err := netip.ParseAddr(d.Value)
		host, ok = identity.HostNet(a), err == nil
	case decision.ScopeCIDR: // all addresses of an IPv6 host
		p, err := netip.ParsePrefix(d.Value)
		host, ok = p, err == nil
	}
	return ok && b.s.chal.passedAt(host)
}

// Status implements admin.Backend.
func (b *AdminBackend) Status(_ context.Context) admin.Status {
	st := admin.Status{Version: orDev(b.s.Version), Commit: b.Commit, StartedAt: b.started,
		Uptime: fmtUptime(time.Since(b.started)), Mode: b.s.gate.Mode(), Health: map[string]string{},
		Requests: b.s.engine.Stats().Requests, Window: b.rec.window(), Tarpit: b.Tarpit(), Rollback: b.Rollout(),
		Feeds: b.Feeds()}
	es := b.s.engine.Stats()
	st.Health["proxy"] = "ok"
	if es.CircuitOpen {
		st.Inspection = admin.InspectionBypassed
		if b.s.engine.Settings().FailClosed {
			st.Inspection = admin.InspectionRefused
		}
		st.Health["proxy"] = "degraded: inspection failed too often and is suspended for a while; until then requests are " + st.Inspection
	}
	st.Health["decisions"] = "ok"
	if b.s.dbErr != nil {
		st.Health["decisions"] = "degraded: running without the decision database: " + b.s.dbErr.Error()
	} else if b.s.db != nil {
		if err := b.s.db.Failing(); err != nil {
			st.Health["decisions"] = fmt.Sprintf("degraded: decisions are not being saved (%d failed writes): %v", b.s.db.Failed(), err)
		}
	}
	if b.s.scen != nil {
		st.Health["scenarios"] = "ok"
		if e := b.s.scen.Report().Errors; len(e) > 0 {
			st.Health["scenarios"] = "degraded: " + e[0].Error()
			if len(e) > 1 {
				st.Health["scenarios"] += fmt.Sprintf(", and %d more (bindii scenarios validate lists them)", len(e)-1)
			}
		} else if d := b.s.scen.Engine.Stats().Disabled; len(d) > 0 {
			st.Health["scenarios"] = "degraded: switched off after crashes: " + strings.Join(d, ", ")
		}
		if n, ago := b.s.scen.Dropped(), time.Since(time.Unix(0, b.s.scen.lastDrop.Load())); n > 0 && ago < recentDrop {
			dropped := fmt.Sprintf("%d requests were not looked at, because too many came at once, the last %s ago", n, ago.Round(time.Second))
			if h := st.Health["scenarios"]; h != "ok" { // a file with an error may stay for months
				st.Health["scenarios"] = h + "; " + dropped
			} else {
				st.Health["scenarios"] = "degraded: " + dropped
			}
		}
	}
	if ss := b.s.score.Engine.Stats(); ss.Dropped > 0 && time.Since(ss.LastDrop) < recentDrop {
		st.Health["scoring"] = fmt.Sprintf("degraded: %d requests were not scored, because too many came at once, the last %s ago", ss.Dropped, time.Since(ss.LastDrop).Round(time.Second))
	} else {
		st.Health["scoring"] = "ok"
	}
	var feedErrs []string
	for _, f := range st.Feeds {
		if f.LastError != "" {
			feedErrs = append(feedErrs, f.Source+": "+f.LastError)
		}
	}
	if len(feedErrs) > 0 {
		st.Health["feeds"] = fmt.Sprintf("degraded: %d source(s) failing: %s", len(feedErrs), strings.Join(feedErrs, "; "))
	}
	if _, ok := st.Health["feeds"]; !ok && len(st.Feeds) > 0 {
		st.Health["feeds"] = "ok"
	}
	if b.s.collab != nil {
		cs := b.s.collab.Client.Status()
		st.Health["collab"] = "ok"
		if cs.LastError != "" {
			st.Health["collab"] = "degraded: " + cs.LastError
		}
	}
	st.CanaryReuse = b.Decoys().CanaryReuse
	st.Decisions = admin.DecisionCounts{ByOrigin: map[string]int{}, ByAction: map[string]int{}}
	if store := b.Decisions(); store != nil {
		st.Decisions.Active, st.Decisions.ByOrigin, st.Decisions.ByAction = store.Counts()
	}
	return st
}

// recentDrop is how long the status shows that events were dropped. The
// metrics keep the total.
const recentDrop = 10 * time.Minute

func orDev(v string) string {
	if v == "" {
		return "dev"
	}
	return v
}

func fmtUptime(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	d = d.Round(time.Minute)
	days := int(d.Hours()) / 24
	h := int(d.Hours()) % 24
	m := int(d.Minutes()) % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd%dh", days, h)
	case h > 0:
		return fmt.Sprintf("%dh%dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}

// Scenarios implements admin.Backend.
func (b *AdminBackend) Scenarios() admin.ScenarioReport {
	out := admin.ScenarioReport{Scenarios: []admin.ScenarioInfo{}}
	if b.s.scen == nil {
		return out
	}
	rep := b.s.scen.Report()
	stats := b.s.scen.Engine.Stats()
	out.Events, out.Matches = stats.Events, stats.Matches
	disabled := map[string]bool{}
	for _, n := range stats.Disabled {
		disabled[n] = true
	}
	for _, sc := range rep.Loaded {
		out.Scenarios = append(out.Scenarios, admin.ScenarioInfo{Name: sc.Name, Type: sc.Type, Origin: sc.Origin, Source: sc.Source,
			Action: sc.Action(), Disabled: sc.Disabled || disabled[sc.Name], Matches: stats.MatchesByScenario[sc.Name]})
	}
	sort.Slice(out.Scenarios, func(i, j int) bool { return out.Scenarios[i].Name < out.Scenarios[j].Name })
	for _, e := range rep.Errors {
		out.Errors = append(out.Errors, e.Error())
	}
	out.Warnings = rep.Warnings
	return out
}

// ReloadScenarios implements admin.Backend.
func (b *AdminBackend) ReloadScenarios() (admin.ScenarioReport, error) {
	if b.s.scen == nil {
		return admin.ScenarioReport{}, errors.New("scenarios are disabled (scenarios.enabled: false)")
	}
	b.s.scen.ReloadNow()
	return b.Scenarios(), nil
}

// Feeds implements admin.Backend.
func (b *AdminBackend) Feeds() []admin.FeedStatus {
	out := []admin.FeedStatus{}
	if b.s.feeds == nil {
		return out
	}
	for name, st := range b.s.feeds.Updater.ActiveSources() {
		out = append(out, admin.FeedStatus{Source: name, Version: st.Current, Phase: string(st.Phase),
			Verified: st.Current != "", ActivatedAt: st.ActivatedAt, LastCheck: st.LastCheck, ExpiresAt: st.ExpiresAt,
			LastError: st.LastError})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// UpdateFeeds implements admin.Backend.
func (b *AdminBackend) UpdateFeeds(ctx context.Context, source string) ([]admin.FeedStatus, error) {
	if b.s.feeds == nil {
		return nil, errors.New("feeds are not configured")
	}
	names := b.s.feeds.Updater.Sources()
	var run []string
	for _, n := range names {
		if source == "" || source == n {
			run = append(run, n)
		}
	}
	if len(run) == 0 {
		return b.Feeds(), fmt.Errorf("no active feed source %q", source)
	}
	var errs []error
	for _, n := range run {
		if err := b.s.feeds.Updater.Update(ctx, n, true); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
		}
	}
	return b.Feeds(), errors.Join(errs...)
}

// RollbackFeed implements admin.Backend.
func (b *AdminBackend) RollbackFeed(source, reason string) (string, error) {
	if b.s.feeds == nil {
		return "", errors.New("feeds are not configured")
	}
	return b.s.feeds.Rollback(source, reason)
}

// Tarpit implements admin.Backend.
func (b *AdminBackend) Tarpit() admin.TarpitStatus {
	t := b.s.decep.Svc.Stats().Tarpit
	out := admin.TarpitStatus{Active: t.Active, Served: t.Served, Fallbacks: t.Fallbacks, EarlyDisconnect: t.EarlyDisconnect,
		HeldSeconds: t.HeldSeconds, TopClients: []admin.CountedEntry{}}
	for ip, n := range t.TopIPs {
		out.TopClients = append(out.TopClients, admin.CountedEntry{Key: ip, Count: uint64(max(n, 0))}) // #nosec G115 -- non-negative
	}
	sortCounted(out.TopClients)
	return out
}

func sortCounted(c []admin.CountedEntry) {
	sort.Slice(c, func(i, j int) bool {
		if c[i].Count != c[j].Count {
			return c[i].Count > c[j].Count
		}
		return c[i].Key < c[j].Key
	})
}

// Decoys implements admin.Backend.
func (b *AdminBackend) Decoys() admin.DecoyReport {
	st := b.s.decep.Svc.Stats()
	out := admin.DecoyReport{Decoys: []admin.DecoyInfo{}, CanaryReuse: st.CanaryReuse, Canaries: st.Canaries}
	for _, d := range b.s.decep.Svc.Decoys() {
		info := admin.DecoyInfo{Path: d.Path, Match: d.Match, Response: d.Response, Canary: d.Canary, Hits: st.DecoyHits[d.Path]}
		if off, why := d.Disabled(); off {
			info.Disabled = why
		}
		out.Decoys = append(out.Decoys, info)
	}
	sort.Slice(out.Decoys, func(i, j int) bool { return out.Decoys[i].Path < out.Decoys[j].Path })
	return out
}

// Rollout implements admin.Backend.
func (b *AdminBackend) Rollout() admin.RollbackStatus {
	set := b.s.gate.settings.Load()
	bs := b.s.gate.Breaker.State()
	out := admin.RollbackStatus{Mode: set.mode, ForcedShadow: bs.Tripped, Reason: bs.Reason}
	if bs.Tripped {
		out.TrippedAt = bs.TrippedAt
	}
	if set.mode == "canary" {
		out.CanaryPercent, out.CanaryKey = set.percent, set.canaryKey
	}
	return out
}

// ResumeRollout implements admin.Backend.
func (b *AdminBackend) ResumeRollout() bool { return b.s.gate.Resume() }

// Top implements admin.Backend: detections by client, ASN, scenario and
// path over the last since (at most 24 hours), all from the same window.
func (b *AdminBackend) Top(since time.Duration) admin.Top {
	since = min(max(since, time.Minute), 24*time.Hour)
	t := b.rec.top(since)
	t.Since = time.Now().Add(-since)
	return t
}

// Inspect implements admin.Backend.
func (b *AdminBackend) Inspect(key string) (admin.Inspect, error) {
	key = strings.TrimSpace(key)
	store := b.Decisions()
	if store == nil {
		return admin.Inspect{}, errors.New("the decision store is not available")
	}
	out := admin.Inspect{Key: key, Decisions: []decision.Decision{}}
	var c identity.Client
	var sk scoring.Key
	if a, err := netip.ParseAddr(key); err == nil {
		a = a.Unmap()
		out.Kind, out.Key = "ip", a.String()
		c = identity.Client{IP: a}
		if b.s.ident != nil && b.s.ident.enricher != nil {
			c.ASN = b.s.ident.enricher.Lookup(a).ASN
		}
		out.ASN = c.ASN
		sk = scoring.Key{Kind: scoring.KeyIP, Val: identity.HostName(a)}
		if r, ok := b.allowReason(c); ok {
			out.Allowlisted = r
		}
		// One that is allowlisted is counted apart from its /64. Its address does not
		// tell if that is for its User-Agent.
		if own := (scoring.Key{Kind: scoring.KeyIP, Val: out.Key}); own != sk {
			if _, ok := b.s.score.Engine.Store().Get(own); ok {
				sk = own
			}
		}
	} else if len(key) >= 8 && len(key) <= 128 && !strings.ContainsAny(key, " /") {
		out.Kind = "correlation"
		c = identity.Client{CorrelationKey: key}
		sk = scoring.Key{Kind: scoring.KeyCorrelation, Val: key}
	} else {
		return admin.Inspect{}, errors.New("expected an IP address or a correlation key")
	}
	out.Decisions = store.Find(decision.Filter{IncludeShadow: true}, func(d decision.Decision) bool {
		return decisionCovers(d, out.Kind, out.Key, c)
	}, 100)
	if d, ok := store.Lookup(c, ""); ok {
		out.Effective = &d
	}
	for _, r := range store.RecentlyRemoved(decision.Filter{IncludeShadow: true}, 0) {
		if decisionCovers(r.Decision, out.Kind, out.Key, c) {
			out.Removed = append(out.Removed, r)
			if len(out.Removed) >= 20 {
				break
			}
		}
	}
	if sum, ok := b.s.score.Engine.Store().Get(sk); ok {
		out.Behaviour = map[string]float64{
			"requests_60s": float64(sum.ShortRequests), "errors_60s": float64(sum.ShortErrors),
			"not_found_60s": float64(sum.ShortNotFound), "decoy_hits_60s": float64(sum.ShortDecoy),
			"requests_30m": float64(sum.LongRequests), "errors_30m": float64(sum.LongErrors),
			"distinct_paths": float64(sum.DistinctPaths), "distinct_ips": float64(sum.DistinctIPs),
			"distinct_user_agents": float64(sum.DistinctUAs), "retry_loops": sum.RetryLoops,
			"sequential_walk": sum.SeqWalk,
		}
	}
	out.Recent = b.rec.forClient(out.Key)
	return out, nil
}

// decisionCovers reports whether d applies to the inspected key.
func decisionCovers(d decision.Decision, kind, key string, c identity.Client) bool {
	switch {
	case kind == "ip" && d.Scope == decision.ScopeIP:
		return d.Value == key
	case kind == "ip" && d.Scope == decision.ScopeCIDR:
		p, err := netip.ParsePrefix(d.Value)
		return err == nil && p.Contains(c.IP)
	case kind == "ip" && d.Scope == decision.ScopeASN:
		return c.ASN != 0 && d.Value == fmt.Sprint(c.ASN)
	case kind == "correlation" && d.Scope == decision.ScopeCorrelation:
		return d.Value == key
	case d.Scope == decision.ScopeClient:
		host, k, _ := decision.SplitClient(d.Value)
		return kind == "ip" && host.Contains(c.IP) || kind == "correlation" && k == key
	}
	return false
}

func (b *AdminBackend) allowReason(c identity.Client) (string, bool) {
	g := b.s.gate
	if r, ok := g.settings.Load().allow.Match(c, ""); ok {
		return string(r), true
	}
	if g.dynamicallyAllowed(c.IP) {
		return "remembered verdict (verified crawler, Web Bot Auth, ASN or user agent rule)", true
	}
	return "", false
}

// AllowList implements admin.Backend.
func (b *AdminBackend) AllowList() admin.AllowList {
	g := b.s.gate
	g.mu.Lock()
	a := g.allowCfg
	g.mu.Unlock()
	g.dynMu.RLock()
	rem := len(g.dyn)
	g.dynMu.RUnlock()
	cfg := b.s.prov.Current().Config()
	out := admin.AllowList{CIDRs: nz(a.CIDRs), CIDRFiles: nz(a.CIDRFiles), ASNs: a.ASNs, ASNFiles: nz(a.ASNFiles), Paths: nz(a.Paths),
		UserAgents: []string{}, VerifiedBots: a.VerifiedBots.Enabled, WebBotAuth: cfg.Allowlist.WebBotAuth.Enabled, Remembered: rem}
	if out.ASNs == nil {
		out.ASNs = []uint32{}
	}
	for _, u := range a.UserAgents {
		out.UserAgents = append(out.UserAgents, u.Match+" from "+strings.Join(u.CIDRs, ", "))
	}
	return out
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// AllowCheck implements admin.Backend. Only address and network rules
// can be checked without a request: user agent rules, path rules and
// crawler verification need one.
func (b *AdminBackend) AllowCheck(ip string) (admin.AllowCheck, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return admin.AllowCheck{}, err
	}
	a = a.Unmap()
	c := identity.Client{IP: a}
	if b.s.ident != nil && b.s.ident.enricher != nil {
		c.ASN = b.s.ident.enricher.Lookup(a).ASN
	}
	out := admin.AllowCheck{IP: a.String(), ASN: c.ASN}
	out.Reason, out.Allowlisted = b.allowReason(c)
	return out, nil
}

// Subscribe implements admin.Backend.
func (b *AdminBackend) Subscribe(after uint64) (<-chan admin.Event, func()) {
	return b.rec.subscribe(after)
}

// --- activity recorder ---

// activity keeps 24 hours of per-minute counters, a bounded list of
// recent events, and fans events out to dashboard subscribers. Recording
// never blocks the request path: slow subscribers miss events.
type activity struct {
	now func() time.Time

	// reqs counts every request per minute without a lock: the slot
	// holds the minute in the high bits and the count in the low 40.
	reqs [24 * 60]atomic.Uint64

	mu      sync.Mutex
	minutes [24 * 60]minuteCounts
	recent  []admin.Event // see recentLocked
	seq     uint64
	subs    map[chan admin.Event]struct{}
}

type minuteCounts struct {
	minute    int64
	would     map[string]uint64
	enforced  map[string]uint64
	clients   map[string]uint64
	asns      map[string]uint64
	scenarios map[string]uint64
	paths     map[string]uint64
}

const (
	recentEvents = 500
	// maxMinuteKeys bounds each per-minute top list (clients, ASNs,
	// scenarios, paths): 1440 minutes x 4 x 50 keys, paths clipped to 128
	// bytes, keeps the recorder to a few tens of MB whatever traffic sends.
	maxMinuteKeys  = 50
	subscriberBuf  = 64
	maxSubscribers = 32
)

func newActivity(now func() time.Time) *activity {
	// Sequence numbers start from the clock, so they keep increasing
	// across restarts and a reconnecting client never mistakes new events
	// for ones it has seen.
	return &activity{now: now, subs: map[chan admin.Event]struct{}{}, seq: uint64(time.Now().UnixMicro())} // #nosec G115 -- after 1970
}

func (a *activity) bucket(t time.Time) *minuteCounts {
	m := t.Unix() / 60
	b := &a.minutes[m%int64(len(a.minutes))]
	if b.minute != m {
		*b = minuteCounts{minute: m}
	}
	return b
}

// Each request slot packs a minute tag (the minute number modulo 2^24,
// about 31 years, far longer than the 24 hour ring) in the high 24 bits
// and the count in the low 40.
const (
	reqCountBits = 40
	reqTagMask   = 1<<24 - 1
	reqCountMask = 1<<reqCountBits - 1
)

func minuteTag(m int64) uint64 { return uint64(m) & reqTagMask } // #nosec G115 -- masked

// countRequest adds one to the minute's request counter.
func (a *activity) countRequest(t time.Time) {
	m := t.Unix() / 60
	tag := minuteTag(m)
	slot := &a.reqs[m%int64(len(a.reqs))]
	for {
		old := slot.Load()
		next := tag<<reqCountBits | 1
		if old>>reqCountBits == tag {
			next = old + 1
		}
		if slot.CompareAndSwap(old, next) {
			return
		}
	}
}

// requestsSince sums the counters of minutes after cut (and not in the
// future).
func (a *activity) requestsSince(cut int64) uint64 {
	now := a.now().Unix() / 60
	var n uint64
	for m := cut + 1; m <= now; m++ {
		v := a.reqs[m%int64(len(a.reqs))].Load()
		if v>>reqCountBits == minuteTag(m) {
			n += v & reqCountMask
		}
	}
	return n
}

func (a *activity) observe(rc *RequestContext) {
	now := rc.ReceivedAt
	if now.IsZero() {
		now = a.now()
	}
	a.countRequest(now)
	decoy := rc.Intended.Kind == ActionDecoy
	if !rc.Intended.Kind.Enforcing() && !decoy {
		return // the common case: no lock taken
	}
	if rc.Applied.Reason == reasonPassed {
		return // nothing would have stopped it
	}
	a.mu.Lock()
	b := a.bucket(now)
	action := rc.Intended.Kind.String()
	enforced := rc.Applied.Kind.Enforcing() && !rc.Applied.Shadow
	if decoy { // served in shadow mode, too, unless that is switched off
		enforced = !rc.FromApp
	}
	if enforced {
		b.enforced = incr(b.enforced, action)
	} else {
		b.would = incr(b.would, action)
	}
	client := ""
	if rc.Client.IP.IsValid() {
		client = rc.Client.IP.String()
		b.clients = incr(b.clients, client)
	}
	if rc.Client.ASN != 0 {
		b.asns = incr(b.asns, fmt.Sprintf("AS%d", rc.Client.ASN))
	}
	if rc.Intended.Scenario != "" {
		b.scenarios = incr(b.scenarios, clip(rc.Intended.Scenario, 128))
	}
	path := ""
	if rc.Request != nil {
		path, _ = scoring.NormalisePath(scoring.RequestPath(rc.Request.URL))
		b.paths = incr(b.paths, clip(path, 128))
	}
	outcome := rc.Rollout
	if outcome == "" {
		outcome = OutcomeShadow
	}
	ev := admin.Event{Time: now.UTC(), Kind: "detection", Client: client, Action: action, Outcome: outcome,
		Scenario: rc.Intended.Scenario, Path: clip(path, 256), Reason: clip(rc.Intended.Reason, 256)}
	a.addLocked(ev)
	a.mu.Unlock()
}

// incr counts k in a map of at most maxMinuteKeys keys. When the map is
// full a new key replaces the smallest count and inherits it plus one
// (the space-saving heavy-hitter algorithm), so a busy client arriving
// late in the minute still reaches the top list; counts of replaced keys
// are over-estimates by at most the smallest count.
func incr(m map[string]uint64, k string) map[string]uint64 {
	if m == nil {
		m = map[string]uint64{}
	}
	if _, ok := m[k]; ok || len(m) < maxMinuteKeys {
		m[k]++
		return m
	}
	minK, minV := "", ^uint64(0)
	for key, v := range m {
		if v < minV || (v == minV && key < minK) {
			minK, minV = key, v
		}
	}
	delete(m, minK)
	m[k] = minV + 1
	return m
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (a *activity) onHit(h deception.Hit) {
	if h.Kind != deception.HitDecoy && h.Kind != deception.HitCanaryReuse {
		return
	}
	client := ""
	for _, k := range h.Keys {
		if k.Kind == scoring.KeyIP {
			client = k.Val
		}
	}
	a.mu.Lock()
	a.addLocked(admin.Event{Time: h.Time.UTC(), Kind: "decoy", Client: client, Action: h.Action, Path: clip(h.Decoy, 256),
		Reason: string(h.Kind)})
	a.mu.Unlock()
}

func (a *activity) onDelta(d decision.Delta) {
	now := a.now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	// Client is the bare value for addresses and correlation keys (so the
	// inspect view finds them), scope-prefixed otherwise.
	client := func(sc decision.Scope, v string) string {
		switch sc {
		case decision.ScopeIP, decision.ScopeCorrelation:
			return v
		case decision.ScopeClient:
			if host, _, ok := decision.SplitClient(v); ok && host.IsSingleIP() {
				return host.Addr().String()
			}
		}
		return string(sc) + " " + v
	}
	for _, x := range d.New {
		a.addLocked(admin.Event{Time: now, Kind: "decision", Client: client(x.Scope, x.Value), Action: x.Action,
			Outcome: x.Origin, Scenario: x.Scenario, Reason: clip(x.Reason, 256)})
	}
	for _, x := range d.Deleted {
		a.addLocked(admin.Event{Time: now, Kind: "removed", Client: client(x.Scope, x.Value)})
	}
}

// recentLocked returns the last recentEvents events, oldest first. The slice
// is only valid while the lock is held.
func (a *activity) recentLocked() []admin.Event {
	return a.recent[max(0, len(a.recent)-recentEvents):]
}

func (a *activity) addLocked(ev admin.Event) {
	a.seq++
	ev.Seq = a.seq
	a.recent = append(a.recent, ev)
	if len(a.recent) >= 2*recentEvents {
		// Many at once: this is on the path of every detected request.
		a.recent = a.recent[:copy(a.recent, a.recent[len(a.recent)-recentEvents:])]
	}
	for ch := range a.subs {
		select {
		case ch <- ev:
		default: // a slow dashboard misses events rather than slowing requests
		}
	}
}

// subscribe returns recent events newer than after (the last event id
// the client saw; 0 means as many as fit) followed by live events. The
// backlog is queued under the lock before the subscriber is registered,
// so it always precedes newer live events.
func (a *activity) subscribe(after uint64) (<-chan admin.Event, func()) {
	ch := make(chan admin.Event, subscriberBuf)
	a.mu.Lock()
	if len(a.subs) >= maxSubscribers {
		a.mu.Unlock()
		close(ch)
		return ch, func() {}
	}
	recent := a.recentLocked()
	start := len(recent)
	for start > max(0, len(recent)-subscriberBuf) && recent[start-1].Seq > after {
		start--
	}
	for _, ev := range recent[start:] {
		ch <- ev // fits: at most subscriberBuf events
	}
	a.subs[ch] = struct{}{}
	a.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			a.mu.Lock()
			delete(a.subs, ch)
			a.mu.Unlock()
		})
	}
}

func (a *activity) window() admin.WindowCounts {
	now := a.now()
	cut := now.Add(-24*time.Hour).Unix() / 60
	out := admin.WindowCounts{Since: now.Add(-24 * time.Hour), WouldAction: map[string]uint64{}, Enforced: map[string]uint64{},
		Requests: a.requestsSince(cut)}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.minutes {
		b := &a.minutes[i]
		if b.minute <= cut || b.minute == 0 {
			continue
		}
		for k, v := range b.would {
			out.WouldAction[k] += v
		}
		for k, v := range b.enforced {
			out.Enforced[k] += v
		}
	}
	return out
}

func (a *activity) top(since time.Duration) admin.Top {
	now := a.now()
	cut := now.Add(-since).Unix() / 60
	clients, asns, scen, paths := map[string]uint64{}, map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
	add := func(dst, src map[string]uint64) {
		for k, v := range src {
			dst[k] += v
		}
	}
	a.mu.Lock()
	for i := range a.minutes {
		b := &a.minutes[i]
		if b.minute < cut || b.minute == 0 {
			continue
		}
		add(clients, b.clients)
		add(asns, b.asns)
		add(scen, b.scenarios)
		add(paths, b.paths)
	}
	a.mu.Unlock()
	return admin.Top{Clients: topN(clients), ASNs: topN(asns), Scenarios: topN(scen), Paths: topN(paths)}
}

func topN(m map[string]uint64) []admin.CountedEntry {
	out := make([]admin.CountedEntry, 0, len(m))
	for k, v := range m {
		out = append(out, admin.CountedEntry{Key: k, Count: v})
	}
	sortCounted(out)
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

func (a *activity) forClient(client string) []admin.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []admin.Event
	for _, ev := range slices.Backward(a.recentLocked()) {
		if ev.Client == client {
			if out = append(out, ev); len(out) == 20 {
				break
			}
		}
	}
	return out
}
