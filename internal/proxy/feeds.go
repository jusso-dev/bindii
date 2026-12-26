package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/feeds"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/rollout"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// IntelSet holds score-only indicators (JA4, correlation keys): they add
// weight to a client's behaviour score but never block on their own,
// because fingerprints are shared by many legitimate clients.
type IntelSet struct {
	JA4         map[string]string // value -> source
	Correlation map[string]string
	Weight      float64
	Shadow      map[string]bool // sources in staging: matches are logged, not scored
}

// apply adds the indicator weight to a client that already scores: the
// result can reach the challenge threshold only together with behaviour.
func (s *IntelSet) apply(c identity.Client, res scoring.Result, challenge float64) scoring.Result {
	if s == nil || s.Weight <= 0 {
		return res
	}
	src, ok := s.JA4[c.JA4]
	kind := "ja4"
	if !ok && c.CorrelationKey != "" && !c.CommonKey {
		if src, ok = s.Correlation[c.CorrelationKey]; !ok && c.OwnKey != "" {
			src, ok = s.Correlation[c.OwnKey]
		}
		kind = "correlation"
	}
	if !ok || s.Shadow[src] {
		return res
	}
	// An indicator adds at most half the challenge threshold, so it can
	// tip behaviour over the line but never decide on its own.
	add := min(s.Weight, challenge/2)
	res.Score = min(res.Score+add, 100)
	res.Reasons = append(res.Reasons, scoring.Reason{Detector: "threat_intel", Contribution: add, KeyKind: kind,
		Detail: "listed in feed " + src})
	return res
}

// FeedService connects the feed updater to decisions, scoring and
// scenarios.
type FeedService struct {
	Updater *feeds.Updater
	log     *slog.Logger
	store   func() *decision.Store
	score   *ScoringService
	scen    *ScenarioService

	mu              sync.Mutex
	action          string
	asnAction       string
	communityAction string
	weight          float64
	capacity        int
	live            map[string]*feedSlot
	staged          map[string]*feedSlot
	names           map[string][]string // source -> decision scenario names it produces
	paused          atomic.Bool
	sinkMu          sync.Map // source -> *sync.Mutex
	cancel          context.CancelFunc
	wg              sync.WaitGroup
}

// FeedOptions configure the feed service.
type FeedOptions struct {
	BindiiVersion string
}

func feedSettings(c *config.Config, o FeedOptions) feeds.Settings {
	revoked := map[string]bool{}
	for _, k := range c.Feeds.RevokedKeys {
		revoked[k] = true
	}
	lim := feeds.DefaultLimits()
	lim.MaxBundle = int64(c.Feeds.MaxBundleMB) << 20
	lim.MaxExtracted = lim.MaxBundle * 10
	lim.MaxEntries = c.Feeds.MaxEntries
	return feeds.Settings{PollInterval: c.Feeds.PollInterval.D(), Jitter: c.Feeds.Jitter, Limits: lim,
		Staged: c.Feeds.Activation == "staged", StagingPeriod: c.Feeds.StagingPeriod.D(), ExpiredGrace: c.Feeds.ExpiredGrace.D(),
		BindiiVersion: o.BindiiVersion, Revoked: revoked}
}

// FeedSources returns every configured source, plus the community feed
// when collaboration receives it. The CLI uses all of them (an operator
// may update a feed by hand while polling is off).
func FeedSources(c *config.Config) ([]feeds.Source, error) {
	return feedSources(c, true)
}

// activeFeedSources returns the sources the daemon runs: the configured
// feeds only when feeds are enabled, and the community feed when
// collaboration receives it.
func activeFeedSources(c *config.Config) ([]feeds.Source, error) {
	return feedSources(c, c.Feeds.Enabled)
}

func feedSources(c *config.Config, configured bool) ([]feeds.Source, error) {
	var out []feeds.Source
	var cfgSrcs []config.FeedSource
	if configured {
		cfgSrcs = c.Feeds.Sources
	}
	for _, s := range cfgSrcs {
		src := feeds.Source{Name: s.Name, URL: s.URL, Path: s.Path, AllowBroad: s.AllowBroadCIDRs}
		for _, k := range s.TrustedKeys {
			pk, err := feeds.ParsePublicKey(k)
			if err != nil {
				return nil, fmt.Errorf("feed %s: %w", s.Name, err)
			}
			src.Trusted = append(src.Trusted, pk)
		}
		if len(s.Subscribe) == 0 {
			src.Scenarios = true
		} else {
			src.Subscribe = map[feeds.IndicatorKind]bool{}
			for _, sub := range s.Subscribe {
				if sub == "scenarios" {
					src.Scenarios = true
					continue
				}
				src.Subscribe[feeds.IndicatorKind(sub)] = true
			}
		}
		out = append(out, src)
	}
	// The community feed (collab, issue #10) is consumed like any signed
	// feed, as source "community", only when collaboration is enabled and
	// the operator chose to receive it.
	if cc := c.Collab; cc.Enabled && cc.ReceiveCommunityFeed && cc.CommunityFeed.URL != "" {
		src := feeds.Source{Name: config.CommunityFeedName, URL: cc.CommunityFeed.URL,
			Subscribe: map[feeds.IndicatorKind]bool{feeds.KindIPv4: true, feeds.KindIPv6: true}}
		for _, k := range cc.CommunityFeed.TrustedKeys {
			pk, err := feeds.ParsePublicKey(k)
			if err != nil {
				return nil, fmt.Errorf("community feed: %w", err)
			}
			src.Trusted = append(src.Trusted, pk)
		}
		out = append(out, src)
	}
	return out, nil
}

// feedsActive reports whether any feed (including the community feed)
// should run.
func feedsActive(c *config.Config) bool {
	return c.Feeds.Enabled || (c.Collab.Enabled && c.Collab.ReceiveCommunityFeed && c.Collab.CommunityFeed.URL != "")
}

// CLIFeedUpdater builds an updater for the CLI, with a sink that only
// records activations (the daemon applies them when it loads the state).
func CLIFeedUpdater(c *config.Config, srcs []feeds.Source, version string, log *slog.Logger) *feeds.Updater {
	return feeds.NewUpdater(FeedRoot(c), feedSettings(c, FeedOptions{BindiiVersion: version}), srcs, nopSink{}, log)
}

type nopSink struct{}

func (nopSink) Activate(feeds.Activation) error { return nil }
func (nopSink) Deactivate(string)               {}

func init() {
	// Feed scenarios are compiled with the scenario engine's validator.
	feeds.ValidateScenario = func(name string, data []byte) error {
		if _, errs := scenario.ParseFile(name, data); len(errs) > 0 {
			return fmt.Errorf("scenario %s: %w", name, errs)
		}
		return nil
	}
	feeds.ScenarioNames = func(name string, data []byte) []string {
		scs, _ := scenario.ParseFile(name, data)
		out := make([]string, 0, len(scs))
		for _, sc := range scs {
			out = append(out, sc.Name)
		}
		return out
	}
}

// FeedRoot is where feed versions live.
func FeedRoot(c *config.Config) string { return filepath.Join(c.State.DataDir, "feeds") }

// NewFeedService builds the feed updater. Feed scenarios are mirrored
// under <data_dir>/feeds/scenarios/<source>/ and loaded by the scenario
// engine as feed scenarios (capped by allow_scenario_actions_above).
func NewFeedService(c *config.Config, store func() *decision.Store, score *ScoringService, scen *ScenarioService, o FeedOptions, log *slog.Logger) (*FeedService, error) {
	if log == nil {
		log = slog.Default()
	}
	srcs, err := activeFeedSources(c)
	if err != nil {
		return nil, err
	}
	f := &FeedService{log: log.With("component", "feeds"), store: store, score: score, scen: scen,
		live: map[string]*feedSlot{}, staged: map[string]*feedSlot{}, names: map[string][]string{}}
	f.applyConfig(c)
	f.Updater = feeds.NewUpdater(FeedRoot(c), feedSettings(c, o), srcs, f, log)
	return f, nil
}

func (f *FeedService) applyConfig(c *config.Config) {
	f.mu.Lock()
	f.action, f.asnAction, f.weight, f.capacity = c.Feeds.IndicatorAction, c.Feeds.ASNAction, c.Feeds.JA4Weight, c.DecisionAPI.MaxDecisions
	f.communityAction = c.Collab.CommunityFeed.Action
	f.mu.Unlock()
}

// Start restores stored versions and starts polling. With feeds
// disabled nothing is loaded: "enabled: false" turns feed content off as
// well as polling.
func (f *FeedService) Start(enabled bool) {
	f.sweep(enabled)
	if !enabled {
		return
	}
	f.Updater.Restore()
	ctx, cancel := context.WithCancel(context.Background())
	f.mu.Lock()
	f.cancel = cancel
	f.mu.Unlock()
	f.wg.Add(2)
	go func() { defer f.wg.Done(); f.Updater.Run(ctx) }()
	go func() { defer f.wg.Done(); f.refreshLoop(ctx) }()
}

// sweep removes feed content that no configured source owns: persisted
// feed decisions and scenario mirrors left from a previous run, after a
// source was removed or feeds were disabled. Restore then re-creates what
// the configured sources' current versions hold.
func (f *FeedService) sweep(enabled bool) {
	configured := map[string]bool{}
	if enabled {
		for _, src := range f.Updater.Sources() {
			configured[src] = true
		}
	}
	store := f.Updater.Store()
	for _, dir := range []string{store.ScenarioDir(), store.StagedScenarioDir()} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !configured[e.Name()] {
				_ = os.RemoveAll(filepath.Join(dir, e.Name()))
			}
		}
	}
	s := f.store()
	if s == nil {
		return
	}
	all, err := s.List(context.Background(), decision.Filter{IncludeShadow: true, Origins: []string{decision.OriginFeed, decision.OriginCollab}})
	if err != nil {
		return
	}
	for _, d := range all {
		src, ok := strings.CutPrefix(d.Scenario, "feed/")
		if !ok {
			src, ok = strings.CutPrefix(d.Reason, FeedReasonPrefix)
		}
		src = strings.TrimSuffix(src, feeds.StagedSuffix)
		if !enabled || (ok && !configured[src]) {
			_, _ = s.Delete(context.Background(), d.ID)
		}
	}
}

// Reload applies configuration changes. Turning feeds off stops polling
// and removes everything feeds contributed; turning them on starts again.
func (f *FeedService) Reload(c *config.Config, o FeedOptions) {
	srcs, err := activeFeedSources(c)
	if err != nil {
		f.log.Error("feed configuration rejected; keeping the previous sources", "error", err.Error())
		return
	}
	f.applyConfig(c)
	was := f.running()
	on := feedsActive(c)
	// Sources removed from the configuration (or all, when disabled) are
	// deactivated.
	f.mu.Lock()
	var gone []string
	active := map[string]bool{}
	for name := range f.live {
		active[name] = true
	}
	for name := range f.staged {
		active[name] = true
	}
	// Configured sources may have an install in flight with no slot yet:
	// they are removed under their lock too.
	for _, name := range f.Updater.Sources() {
		active[name] = true
	}
	for name := range active {
		keep := false
		for _, s := range srcs {
			if s.Name == name {
				keep = true
			}
		}
		if !keep {
			gone = append(gone, name)
		}
	}
	f.mu.Unlock()
	for _, name := range gone {
		f.Updater.Remove(name) // under the source lock: nothing re-activates it
	}
	f.Updater.Apply(feedSettings(c, o), srcs)
	switch {
	case on && !was:
		f.Start(true)
	case !on && was:
		f.stop()
		f.sweep(false) // anything feeds left behind, persisted or not
		f.log.Info("feeds disabled; polling stopped and feed content removed")
	}
	f.publishIntel()
}

func (f *FeedService) running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cancel != nil
}

func (f *FeedService) stop() {
	f.mu.Lock()
	c := f.cancel
	f.cancel = nil
	f.mu.Unlock()
	if c != nil {
		c()
	}
}

// Close stops polling.
func (f *FeedService) Close(ctx context.Context) error {
	f.stop()
	done := make(chan struct{})
	go func() { f.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// refreshLoop re-asserts feed decisions hourly, so their expiry follows
// the feed's validity and nothing the sweeper removed is lost.
func (f *FeedService) refreshLoop(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f.mu.Lock()
			var live, staged []string
			for s := range f.live {
				live = append(live, s)
			}
			for s := range f.staged {
				staged = append(staged, s)
			}
			f.mu.Unlock()
			for _, s := range live {
				func() { defer f.sinkLock(s)(); f.syncDecisions(s, false) }()
			}
			for _, s := range staged {
				func() { defer f.sinkLock(s)(); f.syncDecisions(s, true) }()
			}
		}
	}
}

// Each source has a live slot (enforcing) and, while a new version is
// staged, a staged slot that runs beside it in shadow. Their decisions are
// tagged differently: "feed/<source>" for live indicators and
// "feed/<source>@staged" for staged ones; scenario matches carry the
// scenario name (staged scenarios load with an "@staged" suffix). So
// reconciliation, attribution and rollback never confuse the two.
type feedSlot struct {
	version   string
	byKind    map[feeds.IndicatorKind][]feeds.Indicator
	expires   time.Time
	scenarios []string // scenario names (staged ones without the suffix)
}

func indicatorTag(source string, staged bool) string {
	if staged {
		return "feed/" + source + feeds.StagedSuffix
	}
	return "feed/" + source
}

// sinkLock serialises the sink's work for one source (activation,
// deactivation, refresh), so an hourly refresh can never write back a
// slot that a rollback or removal has just replaced.
func (f *FeedService) sinkLock(source string) func() {
	m, _ := f.sinkMu.LoadOrStore(source, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// Activate implements feeds.Sink.
func (f *FeedService) Activate(a feeds.Activation) error {
	defer f.sinkLock(a.Source)()
	community := a.Source == config.CommunityFeedName
	if community {
		// The community feed contributes addresses only, whatever the
		// bundle carries: no scenarios, ASNs or fingerprints.
		a.Scenarios = nil
	}
	byKind := map[feeds.IndicatorKind][]feeds.Indicator{}
	for _, in := range a.Indicators {
		if community && in.Kind != feeds.KindIPv4 && in.Kind != feeds.KindIPv6 {
			continue
		}
		byKind[in.Kind] = append(byKind[in.Kind], in)
	}
	names := scenarioNames(a.Scenarios)
	slot := &feedSlot{version: a.Version, byKind: byKind, expires: a.ExpiresAt, scenarios: names}
	store := f.Updater.Store()
	f.mu.Lock()
	old := f.live[a.Source]
	f.mu.Unlock()
	if a.Reset && old != nil {
		// Rolling back: drop everything the replaced version decided,
		// including its scenarios' matches.
		f.deleteScenarioDecisions(a.Source, named(old.scenarios, ""))
	}
	if a.Shadow {
		if err := writeScenarioDir(filepath.Join(store.StagedScenarioDir(), a.Source), a.Scenarios); err != nil {
			return err
		}
		f.mu.Lock()
		prevStaged := f.staged[a.Source]
		f.staged[a.Source] = slot
		f.mu.Unlock()
		if prevStaged != nil && prevStaged.version != a.Version {
			f.deleteScenarioDecisions(a.Source, named(prevStaged.scenarios, feeds.StagedSuffix))
		}
	} else {
		if err := writeScenarioDir(filepath.Join(store.ScenarioDir(), a.Source), a.Scenarios); err != nil {
			return err
		}
		_ = os.RemoveAll(filepath.Join(store.StagedScenarioDir(), a.Source))
		f.mu.Lock()
		prevStaged := f.staged[a.Source]
		delete(f.staged, a.Source)
		f.live[a.Source] = slot
		f.mu.Unlock()
		if prevStaged != nil {
			// The staged slot is gone (promoted into live, or replaced):
			// its shadow decisions and scenario matches go with it.
			f.deleteScenarioDecisions(a.Source, named(prevStaged.scenarios, feeds.StagedSuffix))
		}
		f.deleteTagged(indicatorTag(a.Source, true), nil)
		if old != nil {
			// Scenarios the new version dropped: their decisions go too.
			keep := map[string]bool{}
			for _, n := range names {
				keep[n] = true
			}
			var gone []string
			for _, n := range old.scenarios {
				if !keep[n] {
					gone = append(gone, n)
				}
			}
			f.deleteScenarioDecisions(a.Source, named(gone, ""))
		}
	}
	f.syncDecisions(a.Source, a.Shadow)
	f.publishIntel()
	if f.scen != nil {
		f.scen.ReloadNow()
	}
	f.log.Info("feed activated", "source", a.Source, "version", a.Version, "shadow", a.Shadow, "indicators", len(a.Indicators), "scenarios", len(a.Scenarios))
	return nil
}

func scenarioNames(files map[string][]byte) []string {
	var out []string
	for name, data := range files {
		out = append(out, feeds.ScenarioNames(name, data)...)
	}
	return out
}

// Deactivate implements feeds.Sink.
func (f *FeedService) Deactivate(source string) {
	defer f.sinkLock(source)()
	f.mu.Lock()
	delete(f.live, source)
	delete(f.staged, source)
	delete(f.names, source)
	f.mu.Unlock()
	f.deleteTagged(indicatorTag(source, false), nil)
	f.deleteTagged(indicatorTag(source, true), nil)
	// Not only those of the scenarios loaded now: at start none are yet.
	f.deleteScenarioDecisions(source, func(string) bool { return true })
	store := f.Updater.Store()
	_ = os.RemoveAll(filepath.Join(store.ScenarioDir(), source))
	_ = os.RemoveAll(filepath.Join(store.StagedScenarioDir(), source))
	f.publishIntel()
	if f.scen != nil {
		f.scen.ReloadNow()
	}
}

// writeScenarioDir replaces a directory's scenario files atomically.
func writeScenarioDir(dir string, files map[string][]byte) error {
	tmp := dir + ".tmp"
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	for name, data := range files {
		if strings.ContainsAny(name, "/\\") {
			return fmt.Errorf("invalid scenario file name %q", name)
		}
		if err := os.WriteFile(filepath.Join(tmp, name), data, 0o600); err != nil {
			return err
		}
	}
	_ = os.RemoveAll(dir)
	return os.Rename(tmp, dir)
}

// syncDecisions makes the store hold exactly a slot's IP, CIDR and ASN
// indicators as feed decisions under the slot's tag: new ones are added
// (or extended to the feed's expiry), and ones no longer listed are
// deleted. Staged decisions are shadow decisions; the live slot's stay in
// force while a new version is staged.
func (f *FeedService) syncDecisions(source string, staged bool) {
	s := f.store()
	if s == nil || f.paused.Load() {
		return
	}
	f.mu.Lock()
	slot := f.live[source]
	if staged {
		slot = f.staged[source]
	}
	action, asnAction := f.action, f.asnAction
	origin := decision.OriginFeed
	if source == config.CommunityFeedName {
		// Community decisions are collaborative: their own origin, and a
		// non-blocking action by default until the operator trusts them.
		action, origin = f.communityAction, decision.OriginCollab
	}
	f.mu.Unlock()
	if slot == nil {
		return
	}
	tag := indicatorTag(source, staged)
	now := time.Now()
	// An expired feed keeps enforcing until its grace period ends (the
	// updater deactivates it then), so near and after its expiry the
	// decisions are kept about a day ahead. In steps, or every refresh would
	// change every decision.
	exp := slot.expires
	if ahead := now.Truncate(6 * time.Hour).Add(24 * time.Hour); ahead.After(exp) {
		exp = ahead
	}
	keep := map[int64]bool{}
	var errs int
	warned := false
	for _, kind := range []feeds.IndicatorKind{feeds.KindIPv4, feeds.KindIPv6, feeds.KindASN} {
		for _, in := range slot.byKind[kind] {
			scope := decision.ScopeCIDR
			value := in.Value
			switch {
			case kind == feeds.KindASN:
				scope = decision.ScopeASN
			case strings.HasSuffix(value, "/32") && kind == feeds.KindIPv4, strings.HasSuffix(value, "/128"):
				scope, value = decision.ScopeIP, value[:strings.IndexByte(value, '/')]
			}
			if s.Len() >= f.capacity && f.capacity > 0 && !warned {
				warned = true
				f.log.Warn("feed indicators exceed the decision store capacity; some are not enforced", "source", source, "max_decisions", f.capacity)
			}
			act := action
			if kind == feeds.KindASN && asnAction != "" {
				act = asnAction
			}
			if in.Action != "" && decision.ActionRank(in.Action) <= decision.ActionRank(act) {
				act = in.Action // an indicator may lower, never raise, the action
			}
			reason := in.Reason
			if reason == "" {
				reason = "feed " + source
			}
			d, err := s.Add(context.Background(), decision.Decision{Scope: scope, Value: value, Action: act,
				Scenario: tag, Reason: reason, Origin: origin, Shadow: staged,
				CreatedAt: now, ExpiresAt: exp})
			if err != nil {
				errs++
				continue
			}
			if d.Scenario == tag {
				keep[d.ID] = true
			}
		}
	}
	// Reconcile by tag, not by remembered IDs: any stored decision with
	// this slot's tag that the version does not list is deleted, including
	// ones restored from disk after a restart or left by a rolled-back
	// version.
	f.deleteTagged(tag, keep)
	if errs > 0 {
		f.log.Warn("some feed indicators could not be stored", "source", source, "count", errs)
	}
}

// ScenarioStaged reports whether a decision's scenario name belongs to
// staged feed content (a staged slot's indicator tag or a staged scenario).
func (f *FeedService) ScenarioStaged(scenario string) bool {
	return strings.HasSuffix(scenario, feeds.StagedSuffix)
}

// FeedReasonPrefix starts the reason of every decision a feed scenario
// makes, followed by the source name.
const FeedReasonPrefix = decision.FeedReasonPrefix

// SourceOfFile returns the feed source a mirrored scenario file belongs
// to, or "".
func (f *FeedService) SourceOfFile(file string) string {
	store := f.Updater.Store()
	for _, root := range []string{store.ScenarioDir(), store.StagedScenarioDir()} {
		if rel, ok := strings.CutPrefix(file, root+string(os.PathSeparator)); ok {
			src, _, _ := strings.Cut(rel, string(os.PathSeparator))
			return src
		}
	}
	return ""
}

// ScenarioShadow reports whether a feed scenario file belongs to a staged
// version (its matches are shadow decisions).
func (f *FeedService) ScenarioShadow(file string) bool {
	return strings.HasPrefix(file, f.Updater.Store().StagedScenarioDir()+string(os.PathSeparator))
}

// deleteTagged deletes feed decisions whose scenario is tag, except keep.
func (f *FeedService) deleteTagged(tag string, keep map[int64]bool) {
	s := f.store()
	if s == nil {
		return
	}
	all, err := s.List(context.Background(), decision.Filter{IncludeShadow: true, Origins: []string{decision.OriginFeed, decision.OriginCollab}})
	if err != nil {
		return
	}
	for _, d := range all {
		if d.Scenario == tag && !keep[d.ID] {
			_, _ = s.Delete(context.Background(), d.ID)
		}
	}
}

// named matches the given scenario names with suffix appended.
func named(names []string, suffix string) func(string) bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n+suffix] = true
	}
	return func(name string) bool { return set[name] }
}

// deleteScenarioDecisions deletes the decisions that the source's scenarios
// made, for the scenarios that match.
func (f *FeedService) deleteScenarioDecisions(source string, match func(scenario string) bool) {
	s := f.store()
	if s == nil {
		return
	}
	all, err := s.List(context.Background(), decision.Filter{IncludeShadow: true, Origins: []string{decision.OriginFeed, decision.OriginCollab}})
	if err != nil {
		return
	}
	for _, d := range all {
		// Only this source's decisions: two sources may ship the same
		// scenario name.
		if d.Reason == FeedReasonPrefix+source && match(d.Scenario) {
			_, _ = s.Delete(context.Background(), d.ID)
		}
	}
}

// publishIntel rebuilds the score-only indicator set from the live slots
// (staged indicators add no score until promotion).
func (f *FeedService) publishIntel() {
	f.mu.Lock()
	set := &IntelSet{JA4: map[string]string{}, Correlation: map[string]string{}, Weight: f.weight, Shadow: map[string]bool{}}
	for src, slot := range f.live {
		for _, in := range slot.byKind[feeds.KindJA4] {
			set.JA4[in.Value] = src
		}
		for _, in := range slot.byKind[feeds.KindCorrelation] {
			set.Correlation[in.Value] = src
		}
	}
	f.mu.Unlock()
	if f.score != nil && f.score.Stage != nil {
		f.score.Stage.intel.Store(&set)
	}
}

// Rollback reverts a source (operator action or automatic rollback).
func (f *FeedService) Rollback(source, reason string) (string, error) {
	return f.Updater.Rollback(source, reason)
}

// RollbackRecent rolls back feed sources activated within window whose
// content accounts for at least minShare of the enforcement in the
// breaker window (automatic rollback when the breaker trips right after a
// feed update). A trip that the feed did not cause leaves it alone.
func (f *FeedService) RollbackRecent(window time.Duration, minShare float64, share func([]string) float64, reason string) []string {
	var rolled []string
	now := time.Now()
	for name, st := range f.Updater.ActiveSources() {
		// Only a version that went live recently can be blamed: a staged
		// version enforces nothing and is judged by the staging judge.
		if st.Current == "" || st.Phase != feeds.PhaseActive || now.Sub(st.ActivatedAt) > window {
			continue
		}
		f.mu.Lock()
		names := f.names[name]
		f.mu.Unlock()
		if sh := share(names); sh < minShare {
			f.log.Info("enforcement spike not attributed to a recent feed; keeping it", "source", name, "share", sh)
			continue
		}
		if _, err := f.Updater.Rollback(name, reason); err == nil {
			rolled = append(rolled, name)
		}
	}
	return rolled
}

// wireFeeds connects feeds to the gate and deception service: staged
// feed scenarios record shadow decisions, feed scenario updates are
// reported to the rollback breaker, and a breaker trip within the
// rollback window of a feed activation rolls that feed back.
func wireFeeds(g *RolloutGate, d *DeceptionService, f *FeedService) {
	sh := f.ScenarioShadow
	d.feedShadow.Store(&sh)
	so := f.SourceOfFile
	d.feedSourceOf.Store(&so)
	st := f.ScenarioStaged
	d.feedStaged.Store(&st)
	f.Updater.OnUpdate(func(source string, names []string, changed bool) {
		f.mu.Lock()
		_, staged := f.staged[source]
		f.mu.Unlock()
		if staged {
			// Staged content is judged by the staging judge under its
			// "@staged" names, not by the live update-share trip.
			return
		}
		scen := append([]string{indicatorTag(source, false)}, names...) // indicator decisions plus scenario names
		f.mu.Lock()
		f.names[source] = scen
		f.mu.Unlock()
		if changed {
			g.NoteScenarioUpdate("feed "+source, scen)
		}
	})
	f.Updater.OnStaged(func(source string, since time.Time) string {
		f.mu.Lock()
		slot := f.staged[source]
		f.mu.Unlock()
		if slot == nil {
			return ""
		}
		names := []string{indicatorTag(source, true)}
		for _, n := range slot.scenarios {
			names = append(names, n+feeds.StagedSuffix)
		}
		ok, why := g.Breaker.StagedClean(names, since)
		if !ok {
			f.log.Error("staged feed would have tripped the rollback thresholds; it will not be promoted", "source", source, "reason", why)
			return why
		}
		return ""
	})
	g.Breaker.OnChange(func(ev rollout.Event) {
		if !ev.Tripped {
			return
		}
		win := g.Breaker.Window()
		if rolled := f.RollbackRecent(win, g.Breaker.ScenarioShare(), g.Breaker.Share, "automatic rollback: "+ev.Reason); len(rolled) > 0 {
			f.log.Error("feeds rolled back after an enforcement spike", "sources", rolled)
		}
	})
}

// ErrNoFeeds reports that no feed service is running.
var ErrNoFeeds = errors.New("feeds are not enabled")
