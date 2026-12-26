package proxy

import (
	"context"
	"io/fs"
	"log/slog"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/feeds"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
	"github.com/jusso-dev/bindii/scenarios"
)

// MatchSink receives scenario matches. The decision store (issue #8)
// implements it; until then matches are logged and kept in memory so the
// pipeline can act on them.
type MatchSink interface {
	Matched(m scenario.Match)
}

// ScenarioService runs scenarios asynchronously on the event stream.
// Decisions apply to subsequent requests through the decision store (issue
// #8); inline handling of decoy hits on the current request is part of the
// deception engine (issue #6).
type ScenarioService struct {
	// sessionKey hashes session tokens when scoring has not built the
	// event (same derivation as the scoring engine).
	sessionKey func(*RequestContext) string
	Engine     *scenario.Engine
	Loader     *scenario.Loader
	log        *slog.Logger
	queue      chan scenarioItem
	sinks      []MatchSink
	mu         sync.RWMutex
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	report     scenario.LoadReport
	dropped    atomic.Uint64
	// onUpdate receives the names of scenarios a reload added or changed
	// (the rollback breaker watches spikes right after an update).
	onUpdate func(source string, names []string)
	loaded   bool
	apart    func(identity.Client) bool // see ScoringStage.apart
}

// Dropped returns events dropped because the queue was full.
func (s *ScenarioService) Dropped() uint64 { return s.dropped.Load() }

type scenarioItem struct {
	ev    scoring.Event
	score float64
}

// LoaderOptionsFromConfig maps configuration to loader options.
func LoaderOptionsFromConfig(c *config.Config, log *slog.Logger) scenario.LoaderOptions {
	sc := c.Scenarios
	var srcs []scenario.Source
	if sc.Bundled {
		sub, _ := fs.Sub(scenarios.Bundled, ".")
		srcs = append(srcs, scenario.Source{Origin: "bundled", FS: sub})
	}
	for _, d := range sc.Dirs {
		srcs = append(srcs, scenario.Source{Dir: d, Origin: "local"})
	}
	for _, d := range sc.FeedDirs {
		srcs = append(srcs, scenario.Source{Dir: d, Origin: "feed"})
	}
	// Scenarios from signed feeds, mirrored per source by the updater
	// (empty when feeds are off). Staged versions load under an alias so
	// they run in shadow beside the live scenarios of the same name.
	srcs = append(srcs, scenario.Source{Dir: filepath.Join(FeedRoot(c), "scenarios"), Origin: "feed"},
		scenario.Source{Dir: filepath.Join(FeedRoot(c), "scenarios-staged"), Origin: "feed", NameSuffix: feeds.StagedSuffix})
	ovs := map[string]scenario.Override{}
	for name, o := range sc.Overrides {
		ov := scenario.Override{Disabled: o.Disabled}
		if o.Decision != nil {
			ov.Decision = &scenario.DecisionDef{Action: o.Decision.Action, Duration: scenario.Duration(o.Decision.Duration.D()), Scope: o.Decision.Scope, Others: o.Decision.Others}
		}
		ovs[name] = ov
	}
	return scenario.LoaderOptions{Sources: srcs, Disabled: sc.Disabled, Overrides: ovs, MaxFeedAction: maxFeedAction(c), Log: log}
}

// maxFeedAction is the most that scenarios of feeds may do. There are two
// settings for it. The one that is not at its default counts, and the stricter
// one if neither is.
func maxFeedAction(c *config.Config) string {
	usual := config.Defaults()
	a, b := c.Scenarios.MaxFeedAction, c.Feeds.AllowScenarioActionsAbove
	switch {
	case b == "" || b == usual.Feeds.AllowScenarioActionsAbove:
		return a
	case a == usual.Scenarios.MaxFeedAction || decision.ActionRank(b) < decision.ActionRank(a):
		return b
	}
	return a
}

// NewScenarioService loads scenarios, starts the worker and the directory
// watcher, and registers an observer on the pipeline.
func NewScenarioService(cfg *config.Config, pipeline *Engine, score *ScoringService, log *slog.Logger) *ScenarioService {
	if log == nil {
		log = slog.Default()
	}
	sc := cfg.Scenarios
	s := &ScenarioService{
		Engine: scenario.NewEngine(scenario.EngineOptions{Budget: sc.Budget.D(), MaxKeysPerScenario: sc.MaxKeys, Log: log}),
		Loader: scenario.NewLoader(LoaderOptionsFromConfig(cfg, log)),
		log:    log.With("component", "scenario"),
		queue:  make(chan scenarioItem, sc.QueueSize),
	}
	s.sessionKey = func(rc *RequestContext) string {
		return score.Engine.SessionKey(sessionToken(rc.Request, score.cookie.Load()))
	}
	s.apart = score.Stage.apart
	s.Loader.Reload(s.apply)
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.wg.Add(3)
	go func() { defer s.wg.Done(); s.worker(ctx) }()
	go func() { defer s.wg.Done(); s.Engine.Run(ctx) }()
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.reportStats(ctx) }()
	go func() {
		defer s.wg.Done()
		_ = s.Loader.Watch(ctx, 500*time.Millisecond, s.apply)
	}()
	score.Stage.scenariosOn.Store(true)
	pipeline.AddObserver(s)
	return s
}

// PrependSink registers a match sink that runs before the existing ones
// (observability, which must see a match before the decision it creates).
func (s *ScenarioService) PrependSink(sink MatchSink) {
	s.mu.Lock()
	s.sinks = append([]MatchSink{sink}, s.sinks...)
	s.mu.Unlock()
}

// AddSink registers a match sink.
func (s *ScenarioService) AddSink(sink MatchSink) {
	s.mu.Lock()
	s.sinks = append(s.sinks, sink)
	s.mu.Unlock()
}

// Report returns the most recent load report.
func (s *ScenarioService) Report() scenario.LoadReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.report
}

func (s *ScenarioService) apply(rep scenario.LoadReport) {
	for _, e := range rep.Errors {
		s.log.Error("scenario load error", "error", e.Error())
	}
	for _, f := range rep.Kept {
		s.log.Warn("scenario file failed to reload; keeping last good version", "file", f)
	}
	for _, w := range rep.Warnings {
		if !slices.Contains(s.Report().Warnings, w) { // said once, not at each change of a file
			s.log.Warn(w)
		}
	}
	s.Engine.SetScenarios(rep.Loaded)
	s.mu.Lock()
	prev, first := s.report, !s.loaded
	s.report = rep
	s.loaded = true
	cb := s.onUpdate
	s.mu.Unlock()
	if !first && cb != nil {
		if changed := changedScenarios(prev.Loaded, rep.Loaded); len(changed) > 0 {
			cb("scenarios", changed)
		}
	}
	s.log.Info("scenarios loaded", "count", len(rep.Loaded), "errors", len(rep.Errors))
}

// OnUpdate registers the scenario update callback.
func (s *ScenarioService) OnUpdate(f func(source string, names []string)) {
	s.mu.Lock()
	s.onUpdate = f
	s.mu.Unlock()
}

// changedScenarios returns scenarios that are new or whose version or
// definition changed.
func changedScenarios(prev, cur []*scenario.Scenario) []string {
	old := make(map[string]*scenario.Scenario, len(prev))
	for _, p := range prev {
		old[p.Name] = p
	}
	var out []string
	for _, c := range cur {
		o, ok := old[c.Name]
		if c.Disabled {
			continue
		}
		if !ok || o.Disabled || o.Version != c.Version || !reflect.DeepEqual(o.Def, c.Def) {
			out = append(out, c.Name)
		}
	}
	return out
}

// Reload re-reads scenario sources with new configuration.
func (s *ScenarioService) Reload(cfg *config.Config) {
	s.Loader.SetOptions(LoaderOptionsFromConfig(cfg, s.log))
	s.Loader.Reload(s.apply)
}

// Observe implements Observer: enqueue the completed event for the
// scenario worker. A full queue drops and counts the event rather than
// delaying responses.
func (s *ScenarioService) Observe(rc *RequestContext) {
	ev, ok := rc.Annotations[annotationEvent].(*scoring.Event)
	if !ok {
		// Scoring is disabled or inspection was skipped: build the event
		// here so scenarios still see every request.
		ev = buildEvent(rc, s.sessionKey, s.apart)
	}
	score := 0.0
	if r, ok := rc.Annotations[AnnotationScoring].(scoring.Result); ok {
		score = r.Score
	}
	e := *ev
	e.SetStatus(rc.Response.Status)
	e.SetAnswer(rc.Response.Type, rc.Response.Location)
	e.Took = rc.Response.Duration
	e.Broken, e.Known = rc.Response.Broken, rc.Response.Known
	e.ByBindii = !rc.FromApp // without scoring, nobody has said so
	e.RespBytes = rc.Response.Bytes
	select {
	case s.queue <- scenarioItem{ev: e, score: score}:
	default:
		s.dropped.Add(1)
	}
}

func (s *ScenarioService) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case it := <-s.queue:
			for _, m := range s.Engine.Process(&it.ev, it.score) {
				s.emit(m)
			}
		}
	}
}

func (s *ScenarioService) emit(m scenario.Match) {
	s.log.Info("scenario matched", "scenario", m.Scenario, "action", m.Action, "scope", m.Key.Kind.String(),
		"value", m.Key.Val, "duration", m.Duration.String(), "origin", m.Origin)
	s.mu.RLock()
	sinks := s.sinks
	s.mu.RUnlock()
	for _, sink := range sinks {
		sink.Matched(m)
	}
}

// Close stops the worker and watcher.
func (s *ScenarioService) Close(ctx context.Context) error {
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

// reportStats logs engine counters every five minutes until metrics are
// exported (issue #12).
func (s *ScenarioService) reportStats(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			st := s.Engine.Stats()
			s.log.Info("scenario engine stats", "events", st.Events, "matches", st.Matches, "budget_exceeded", st.BudgetExceeded,
				"panics", st.Panics, "disabled", st.Disabled, "queue_dropped", s.Dropped())
		}
	}
}

// ReloadNow re-reads scenario sources with the current options (after a
// feed activation changed the files).
func (s *ScenarioService) ReloadNow() { s.Loader.Reload(s.apply) }
