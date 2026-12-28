package proxy

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/observe"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
	"github.com/jusso-dev/bindii/internal/secretfile"
)

// ObservabilityService wires metrics, tracing, the SIEM decision log and
// alerting to a running Server. Nothing here may slow or fail a request:
// logs and alerts are queued and dropped (counted) when sinks stall.
type ObservabilityService struct {
	s       *Server
	log     *slog.Logger
	version string
	commit  string

	dlog    *observe.DecisionLog
	tracing *observe.Tracing
	hooks   *observe.Webhooks
	alerts  *observe.AlertManager
	camp    *observe.CampaignDetector
	hasher  atomic.Pointer[observe.IPHasher]
	secret  []byte

	propagate atomic.Bool
	rules     atomic.Pointer[config.AlertRules]

	cancel       context.CancelFunc
	wg           sync.WaitGroup
	unsubAlerts  func()
	closed       atomic.Bool
	agenticIdx   atomic.Pointer[agenticIndex]
	randKey      []byte // hashing key when there is no deployment secret
	fingerprints matchTombstones
	lastTrips    atomic.Uint64
	started      time.Time
	contact      time.Duration // between two recorded contacts of a bouncer with an open stream, at most
}

// Metrics (process-wide; the registry deduplicates registration).
var (
	obsOnce            sync.Once
	mRequests          *observe.CounterVec
	mRequestDur        *observe.HistogramVec
	mInspectDur        *observe.HistogramVec
	mDecisions         *observe.CounterVec
	mScore             *observe.HistogramVec
	mFeedUpdates       *observe.CounterVec
	mDecisionLogDrops  *observe.CounterVec
	mDecisionLogErrors *observe.CounterVec
	obsInstances       = map[*ObservabilityService]struct{}{}
	obsInstancesMu     sync.Mutex
)

// ObservabilityOptions configure the service.
type ObservabilityOptions struct {
	Version, Commit string
	// Secret keys the client address hash (privacy.hash_client_ip).
	Secret []byte
	// SpanExporter replaces OTLP (tests use an in-memory exporter).
	SpanExporter sdktrace.SpanExporter
	// WebhookClient replaces the webhook HTTP client (tests), allowing
	// private receivers.
	WebhookClient *http.Client
	// DecisionLogStderr replaces standard error (tests).
	DecisionLogStderr interface{ Write([]byte) (int, error) }
	Now               func() time.Time
}

// NewObservabilityService builds the service from configuration.
func NewObservabilityService(cfg *config.Config, s *Server, o ObservabilityOptions, log *slog.Logger) (*ObservabilityService, error) {
	if log == nil {
		log = slog.Default()
	}
	ob := &ObservabilityService{s: s, log: log.With("component", "observability"), version: o.Version, commit: o.Commit, secret: o.Secret,
		started: time.Now(), contact: decision.SeenEvery + 2*cfg.DecisionAPI.StreamKeepalive.D()}
	registerObsMetrics()
	obsInstancesMu.Lock()
	obsInstances[ob] = struct{}{}
	obsInstancesMu.Unlock()
	oc := cfg.Observability

	// Decision log.
	if oc.DecisionsLog.Enabled {
		do := observe.DecisionLogOptions{Format: oc.DecisionsLog.Format, File: oc.DecisionsLog.File, Buffer: oc.DecisionsLog.Buffer, Version: o.Version,
			MaxSize: int64(oc.DecisionsLog.MaxSizeMB) << 20, MaxFiles: oc.DecisionsLog.MaxFiles,
			OnError: func(msg string, err error) { ob.log.Error(msg, "error", err.Error()) }}
		if o.DecisionLogStderr != nil {
			do.Stderr = o.DecisionLogStderr
		}
		if sl := oc.DecisionsLog.Syslog; sl.Enabled {
			do.Syslog = &observe.SyslogOptions{Network: sl.Network, Address: sl.Address, TLS: sl.TLS, CAFile: sl.CAFile}
		}
		dl, err := observe.NewDecisionLog(do)
		if err != nil {
			return nil, fmt.Errorf("decision log: %w", err)
		}
		ob.dlog = dl
	}

	// Tracing.
	if oc.Tracing.Enabled {
		to := observe.TracingOptions{Exporter: oc.Tracing.Exporter, Endpoint: oc.Tracing.Endpoint, Insecure: oc.Tracing.Insecure, CAFile: oc.Tracing.CAFile,
			SampleRatio: oc.Tracing.SampleRatio, Version: o.Version}
		to.SpanExporter = o.SpanExporter
		tr, err := observe.NewTracing(context.Background(), to)
		if err != nil {
			_ = ob.Close(context.Background())
			return nil, fmt.Errorf("tracing: %w", err)
		}
		ob.tracing = tr
		ob.propagate.Store(oc.Tracing.PropagateUpstream)
		s.engine.SetTracer(tracerAdapter{ob})
	}

	// Alerts.
	targets, err := webhookTargets(oc.Alerts)
	if err != nil {
		_ = ob.Close(context.Background())
		return nil, err
	}
	host, _ := os.Hostname() // of several instances, which one
	wo := observe.WebhookOptions{Instance: host, AllowedHosts: oc.Alerts.AllowedHosts, PrivateHosts: oc.Alerts.PrivateHosts, HTTPClient: o.WebhookClient,
		Log: func(msg string, args ...any) { ob.log.Warn(msg, args...) }}
	ob.hooks = observe.NewWebhooks(wo, targets)
	ob.alerts = observe.NewAlertManager(ob.hooks.Send, oc.Alerts.RepeatInterval.D(), func() string { return s.gate.Mode() }, o.Now)
	cr := oc.Alerts.Rules.CampaignDetected
	ob.camp = observe.NewCampaignDetector(observe.CampaignOptions{Window: cr.Window.D(), MinDistinctClients: cr.MinDistinctClients,
		MinDecisions: cr.MinDecisions}, o.Now)
	rules := oc.Alerts.Rules
	ob.rules.Store(&rules)
	ob.applyPrivacy(cfg)

	s.engine.SetStageTimer(func(stage string, d time.Duration) { mInspectDur.Observe(d.Seconds(), stage) })
	s.engine.AddObserver(ObserverFunc(ob.observe))
	s.decep.Svc.AddSink(ob.onHit)
	if s.feeds != nil {
		s.feeds.Updater.OnResult(func(source, result string) { mFeedUpdates.Inc(source, result) })
	}
	// Every decision created in the store, whoever made it (scenarios,
	// scoring, decoys, feeds, the APIs), is counted and logged.
	if st := s.decep.DecisionStore(); st != nil {
		st.OnCreate(ob.onDecision)
	}
	if s.scen != nil {
		s.scen.PrependSink(ob) // before the deception sink creates decisions
	}
	ob.lastTrips.Store(s.engine.Stats().BreakerTrips)
	ob.unsubAlerts = observe.DefaultAlerts.Subscribe(ob.onAlert)
	return ob, nil
}

func webhookTargets(a config.Alerts) ([]observe.WebhookTarget, error) {
	var out []observe.WebhookTarget
	for _, w := range a.Webhooks {
		u := w.URL
		if w.URLFile != "" {
			var err error
			if u, err = secretfile.Read(w.URLFile); err != nil {
				return nil, fmt.Errorf("webhook %s: %w", w.Name, err)
			}
		}
		if err := config.WebhookAllowed(u, a.AllowedHosts); err != nil {
			return nil, fmt.Errorf("webhook %s: %w", w.Name, err)
		}
		f := w.Format
		if f == "" {
			f = "generic"
		}
		out = append(out, observe.WebhookTarget{Name: w.Name, URL: u, Format: f, MinSeverity: w.MinSeverity})
	}
	return out, nil
}

func registerObsMetrics() {
	obsOnce.Do(func() {
		reg := observe.Default
		mRequests = reg.Counter("bindii_requests_total", "Requests handled, by route template, method and status class.", "route", "method", "status_class")
		mRequestDur = reg.Histogram("bindii_request_duration_seconds", "Request duration including the upstream, by route template.", observe.DefBuckets, "route")
		mInspectDur = reg.Histogram("bindii_inspection_duration_seconds", "Time spent in each inspection stage.", observe.DefBuckets, "stage")
		mDecisions = reg.Counter("bindii_decisions_total", "Decisions created, by action, origin, scenario and shadow.", "action", "origin", "scenario", "shadow")
		mScore = reg.Histogram("bindii_score_histogram", "Behaviour scores of scored requests.", []float64{10, 20, 30, 40, 50, 60, 70, 80, 90, 100})
		mFeedUpdates = reg.Counter("bindii_feed_updates_total", "Feed update attempts, by source and result.", "source", "result")
		mDecisionLogDrops = reg.Counter("bindii_decision_log_dropped_total", "Decision log records dropped because a sink could not keep up, by sink.", "sink")
		mDecisionLogErrors = reg.Counter("bindii_decision_log_write_errors_total", "Decision log write and reopen errors.")
		reg.GaugeFunc("bindii_build_info", "Build information.", []string{"version", "commit", "go_version"}, func() []observe.Sample {
			var out []observe.Sample
			eachObs(func(o *ObservabilityService) {
				out = append(out, observe.Sample{Labels: []string{orDev(o.version), orDev(o.commit), goVersion()}, Value: 1})
			})
			return out
		})
		reg.CounterFunc("bindii_inspection_budget_exceeded_total", "Requests whose inspection exceeded the time budget.", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) { n += o.s.engine.Stats().BudgetExceeded })
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.CounterFunc("bindii_unread_responses_ended_total", "Connections and HTTP/2 responses ended because the client did not read.", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) {
				if r := o.s.engine.readers; r != nil {
					n += r.ended.Load()
				}
			})
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.GaugeFunc("bindii_open_connections", "Open connections of clients.", nil, func() []observe.Sample {
			n := 0
			eachObs(func(o *ObservabilityService) { n += o.s.conns.count() })
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.CounterFunc("bindii_connections_closed_total", "Connections closed because there were too many.", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) { n += o.s.conns.closed.Load() })
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.GaugeFunc("bindii_circuit_open", "1 while the inspection circuit breaker is open (failing open).", nil, func() []observe.Sample {
			v := 0.0
			eachObs(func(o *ObservabilityService) {
				if o.s.engine.Stats().CircuitOpen {
					v = 1
				}
			})
			return []observe.Sample{{Value: v}}
		})
		reg.GaugeFunc("bindii_decision_database_up", "0 while Bindii runs without its decision database (it could not be opened at start).", nil, func() []observe.Sample {
			v := 1.0
			eachObs(func(o *ObservabilityService) {
				if o.s.dbErr != nil {
					v = 0
				}
			})
			return []observe.Sample{{Value: v}}
		})
		reg.CounterFunc("bindii_decision_write_failures_total", "Failed writes to the decision database; the changes are tried again.", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) {
				if o.s.db != nil {
					n += o.s.db.Failed()
				}
			})
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.GaugeFunc("bindii_active_decisions", "Active decisions by scope and action.", []string{"scope", "action"}, func() []observe.Sample {
			counts := map[[2]string]int{}
			eachObs(func(o *ObservabilityService) {
				if st := o.s.decep.DecisionStore(); st != nil {
					for k, v := range st.CountsByScopeAction() {
						counts[k] += v
					}
				}
			})
			out := make([]observe.Sample, 0, len(counts))
			for k, v := range counts {
				out = append(out, observe.Sample{Labels: []string{k[0], k[1]}, Value: float64(v)})
			}
			return out
		})
		reg.CounterFunc("bindii_scenario_matches_total", "Scenario matches by scenario.", []string{"scenario"}, func() []observe.Sample {
			sum := map[string]uint64{}
			eachObs(func(o *ObservabilityService) {
				if o.s.scen != nil {
					for k, v := range o.s.scen.Engine.Stats().MatchesByScenario {
						sum[k] += v
					}
				}
			})
			out := make([]observe.Sample, 0, len(sum))
			for k, v := range sum {
				out = append(out, observe.Sample{Labels: []string{k}, Value: float64(v)})
			}
			return out
		})
		reg.CounterFunc("bindii_scenario_budget_exceeded_total", "Scenario evaluations cut short by the per-event budget.", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) {
				if o.s.scen != nil {
					n += o.s.scen.Engine.Stats().BudgetExceeded
				}
			})
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.CounterFunc("bindii_events_dropped_total", "Requests that scoring or the scenarios did not look at, because too many came at once.", []string{"engine"}, func() []observe.Sample {
			var scored, matched uint64
			eachObs(func(o *ObservabilityService) {
				scored += o.s.score.Engine.Stats().Dropped
				if o.s.scen != nil {
					matched += o.s.scen.Dropped()
				}
			})
			return []observe.Sample{{Labels: []string{"scenario"}, Value: float64(matched)}, {Labels: []string{"scoring"}, Value: float64(scored)}}
		})
		reg.GaugeFunc("bindii_state_entries", "Behaviour state entries by key kind.", []string{"key_kind"}, func() []observe.Sample {
			sum := map[string]int{}
			eachObs(func(o *ObservabilityService) {
				for k, v := range o.s.score.Engine.Store().Stats().ByKind {
					sum[k.String()] += v
				}
			})
			out := make([]observe.Sample, 0, len(sum))
			for k, v := range sum {
				out = append(out, observe.Sample{Labels: []string{k}, Value: float64(v)})
			}
			return out
		})
		reg.CounterFunc("bindii_state_evictions_total", "Behaviour state entries evicted to stay within memory.", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) {
				n += o.s.score.Engine.Store().Stats().Evictions
				if o.s.scen != nil {
					n += o.s.scen.Engine.Stats().Evicted
				}
			})
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.GaugeFunc("bindii_feed_version_info", "Installed feed versions (1 for the active version).", []string{"source", "version"}, func() []observe.Sample {
			var out []observe.Sample
			eachObs(func(o *ObservabilityService) {
				if o.s.feeds == nil {
					return
				}
				for name, st := range o.s.feeds.Updater.ActiveSources() {
					if st.Current != "" {
						out = append(out, observe.Sample{Labels: []string{name, st.Current}, Value: 1})
					}
				}
			})
			return out
		})
		reg.GaugeFunc("bindii_bouncer_last_seen_seconds", "Seconds since the last contact with each bouncer, which an open stream has all the time (to within a minute or so).", []string{"bouncer"}, func() []observe.Sample {
			var out []observe.Sample
			now := time.Now()
			eachObs(func(o *ObservabilityService) {
				if o.s.keys == nil {
					return
				}
				list, err := o.s.keys.List(context.Background())
				if err != nil {
					return
				}
				for _, b := range list {
					if b.LastSeen.IsZero() {
						continue
					}
					out = append(out, observe.Sample{Labels: []string{b.Name}, Value: now.Sub(b.LastSeen).Seconds()})
				}
			})
			return out
		})
		reg.CounterFunc("bindii_campaign_observations_dropped_total", "Campaign rule observations dropped because the detector fell behind.", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) { n += o.camp.Dropped() })
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.CounterFunc("bindii_trace_spans_shed_total", "Stage spans dropped because the trace buffer was full (the decision span is still kept).", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) { n += o.tracing.SpansShed() })
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.CounterFunc("bindii_alerts_sent_total", "Alert notifications delivered to webhooks.", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) { s, _ := o.hooks.Stats(); n += s })
			return []observe.Sample{{Value: float64(n)}}
		})
		reg.CounterFunc("bindii_alerts_failed_total", "Alert notifications that could not be delivered.", nil, func() []observe.Sample {
			var n uint64
			eachObs(func(o *ObservabilityService) { _, f := o.hooks.Stats(); n += f })
			return []observe.Sample{{Value: float64(n)}}
		})
	})
}

func eachObs(f func(*ObservabilityService)) {
	obsInstancesMu.Lock()
	list := make([]*ObservabilityService, 0, len(obsInstances))
	for o := range obsInstances {
		list = append(list, o)
	}
	obsInstancesMu.Unlock()
	for _, o := range list {
		f(o)
	}
}

func goVersion() string { return strings.TrimPrefix(runtime.Version(), "go") }

func statusClass(code int) string {
	if code < 100 || code > 599 {
		return "other"
	}
	return strconv.Itoa(code/100) + "xx"
}

// method bounds the method label to standard methods.
func method(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete,
		http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return m
	}
	return "OTHER"
}

// routeLabel is the route template the request was (or would have been)
// sent to: the same label for blocked, decoy and proxied requests, and
// for metrics and traces. Templates come from the configuration, so
// cardinality is bounded by the number of routes.
func (o *ObservabilityService) routeLabel(rc *RequestContext) string {
	if rc.Route != "" {
		return rc.Route
	}
	if rc.Request != nil {
		return o.s.routeFor(rc.Request)
	}
	return "unmatched"
}

// observe runs after every request: metrics, and a decision log record
// for requests with an enforcing intended action.
func (o *ObservabilityService) observe(rc *RequestContext) {
	if o.closed.Load() {
		return
	}
	route := o.routeLabel(rc)
	m := ""
	if rc.Request != nil {
		m = method(rc.Request.Method)
	}
	mRequests.Inc(route, m, statusClass(rc.Response.Status))
	mRequestDur.Observe(rc.Response.Duration.Seconds(), route)
	res, scored := rc.Annotations[AnnotationScoring].(scoring.Result)
	if scored {
		mScore.Observe(res.Score)
	}
	if !rc.Intended.Kind.Enforcing() && rc.Intended.Kind != ActionDecoy {
		return
	}
	outcome := rc.Rollout
	if outcome == "" {
		outcome = OutcomeShadow
	}
	ev := observe.DecisionEvent{Time: rc.ReceivedAt, Kind: "detection", RequestID: rc.RequestID, Action: rc.Intended.Kind.String(),
		Outcome: outcome, Shadow: !rc.Applied.Kind.Enforcing() || rc.Applied.Shadow, Scenario: rc.Intended.Scenario,
		ClientIP: o.ip(rc.Client.IP.String()), ASN: rc.Client.ASN, Country: rc.Client.Country, JA4: rc.Client.JA4,
		H2: rc.Client.H2Fingerprint, Status: rc.Response.Status}
	if !rc.Client.CommonKey {
		ev.Correlation = rc.Client.CorrelationKey
	}
	if rc.Intended.Reason != "" {
		ev.Reasons = append(ev.Reasons, rc.Intended.Reason)
	}
	if w := rc.Waived; w.Kind.Enforcing() {
		ev.Reasons = append(ev.Reasons, strings.TrimSpace("waived "+w.Kind.String()+" "+w.Scenario))
	}
	if scored {
		ev.Score = res.Score
		for i, r := range res.Reasons {
			if i >= 8 {
				break
			}
			ev.Reasons = append(ev.Reasons, r.Detector)
		}
	}
	if rc.Request != nil {
		ev.Method = m
		ev.Path, _ = scoring.NormalisePath(scoring.RequestPath(rc.Request.URL))
		ev.UserAgent = rc.Client.UserAgent
		if sc := trace.SpanContextFromContext(rc.Request.Context()); sc.IsValid() {
			ev.TraceID = sc.TraceID().String()
		}
	}
	if o.dlog != nil {
		o.dlog.Log(ev)
	}

}

// isAgentic reports whether a loaded scenario is labelled
// category: agentic-attack (looked up in the engine's current set, so it
// is never stale after a reload).
func (o *ObservabilityService) isAgentic(scenario string) bool {
	if o.s.scen == nil || scenario == "" {
		return false
	}
	set := o.s.scen.Engine.Scenarios()
	idx := o.agenticIdx.Load()
	if idx == nil || len(idx.of) != len(set) || (len(set) > 0 && &idx.of[0] != &set[0]) {
		// The scenario set changed (reload): rebuild the name index.
		m := make(map[string]bool, len(set))
		for _, sc := range set {
			m[sc.Name] = sc.Labels["category"] == "agentic-attack"
		}
		idx = &agenticIndex{of: set, m: m}
		o.agenticIdx.Store(idx)
	}
	if v, ok := idx.m[scenario]; ok {
		return v
	}
	return idx.m[strings.TrimSuffix(scenario, "@staged")]
}

// agenticIndex caches which scenarios are agentic for one scenario set.
// The engine replaces its scenario slice on every load, so the backing
// array identifies a set.
type agenticIndex struct {
	of []*scenario.Scenario
	m  map[string]bool
}

// createsDecision mirrors DeceptionService.Matched: matches that it turns
// into decisions are counted when the decision is created.
func createsDecision(m scenario.Match) bool {
	kind, ok := ParseActionKind(m.Action)
	return ok && kind != ActionLog && m.Duration > 0 && m.Key.Val != ""
}

func (o *ObservabilityService) ip(s string) string {
	if h := o.hasher.Load(); h != nil {
		return h.Hash(s)
	}
	return s
}

func (o *ObservabilityService) onHit(h deception.Hit) {
	if o.closed.Load() {
		return
	}
	client := ""
	for _, k := range h.Keys {
		if k.Kind == scoring.KeyIP {
			client = k.Val
		}
	}
	if h.Kind == deception.HitDecoy && client != "" {
		o.camp.ObserveDecoy(client, h.Decoy)
	}
	// Decoy hits are detections already (via the decoy stage and the
	// observer); canary reuse happens on ordinary requests, so it is
	// logged here.
	if h.Kind != deception.HitCanaryReuse || o.dlog == nil {
		return
	}
	path, _ := scoring.NormalisePath(h.Path)
	o.dlog.Log(observe.DecisionEvent{Time: h.Time, Kind: "detection", Action: h.Action, Outcome: "canary_reuse", Shadow: h.Shadow,
		Scenario: "bindii/canary-reuse", ClientIP: o.ip(client), Path: path, Method: h.Method, UserAgent: h.UserAgent,
		Reasons: []string{string(h.Kind)}})
}

// onDecision logs decisions created in the store and counts them.
func (o *ObservabilityService) onDecision(d decision.Decision) {
	if o.closed.Load() {
		return
	}
	scen := d.Scenario
	if len(scen) > 64 {
		scen = scen[:64]
	}
	mDecisions.Inc(d.Action, d.Origin, scen, strconv.FormatBool(d.Shadow))
	// Campaigns: decisions with no originating match in this process (API
	// and bouncer clients, feed indicators, collaboration) count once,
	// here. Decisions a scenario match created were counted with the
	// match (Matched left a tombstone).
	if o.isAgentic(d.Scenario) && !o.fingerprints.take(campaignClient(d.Scope, d.Value), d.Scenario) {
		asn := uint32(0)
		if d.Scope == decision.ScopeIP && o.s.ident != nil && o.s.ident.enricher != nil {
			if a, err := netip.ParseAddr(d.Value); err == nil {
				asn = o.s.ident.enricher.Lookup(a).ASN
			}
		}
		who := campaignClient(d.Scope, d.Value)
		if d.Scope == decision.ScopeIP {
			who = d.Value // the same client key as a match from that address
		}
		o.camp.Observe(who, d.Scenario, asn, "", "")
	}
	if o.dlog == nil {
		return
	}
	v, client := d.Value, ""
	switch d.Scope {
	case decision.ScopeIP:
		v = o.ip(v)
		client = v // source.ip / src, so SIEM address queries find decisions too
	case decision.ScopeCIDR:
		v = o.ip(v) // a /32 or /128 network is an address
	case decision.ScopeClient:
		if at, key, ok := strings.Cut(v, "|"); ok {
			v = o.ip(at) + "|" + key
			if !strings.Contains(at, "/") { // the /64 of an IPv6 host is no address, which log stores insist on
				client = o.ip(at)
			}
		}
	}
	o.dlog.Log(observe.DecisionEvent{Time: d.CreatedAt, Kind: "decision", Action: d.Action, Outcome: "created", Shadow: d.Shadow,
		Scenario: d.Scenario, Origin: d.Origin, Reasons: nonEmpty(d.Reason), Duration: d.ExpiresAt.Sub(d.CreatedAt).Round(time.Millisecond),
		Scope: string(d.Scope), Value: v, ClientIP: client})
}

// matchTombstones marks matches that are about to create a decision, so
// the decision is not counted again (the match sink runs just before the
// deception sink adds the decision). Bounded; each mark is taken once.
// A mark left behind (the decision was an extension, or the gate made
// none) can only, within its one-minute life, keep one decision for that
// key and scenario from another source from being counted again, which
// errs towards fewer alerts.
type matchTombstones struct {
	mu sync.Mutex
	m  map[string]time.Time
}

const maxTombstones = 4096

func (h *matchTombstones) put(client, scenario string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if h.m == nil {
		h.m = map[string]time.Time{}
	}
	if len(h.m) >= maxTombstones {
		for k, t := range h.m {
			if now.Sub(t) > time.Minute {
				delete(h.m, k)
			}
		}
		if len(h.m) >= maxTombstones {
			h.m = map[string]time.Time{}
		}
	}
	h.m[client+"\x00"+scenario] = now
}

// take reports whether a fresh mark existed, removing it.
func (h *matchTombstones) take(client, scenario string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := client + "\x00" + scenario
	t, ok := h.m[k]
	delete(h.m, k)
	return ok && time.Since(t) < time.Minute
}

// campaignClient keys a client the same way for matches and decisions.
func campaignClient(scope decision.Scope, v string) string { return string(scope) + ":" + v }

// Matched implements MatchSink: every agentic scenario match counts
// towards the campaign rule, and log-only matches (which create no
// decision) are written to the SIEM log as detections.
func (o *ObservabilityService) Matched(m scenario.Match) {
	if o.closed.Load() {
		return
	}
	if m.Labels["category"] == "agentic-attack" {
		// Every agentic match counts, here, once: repeat triggers by the
		// same client count too, whatever the scenario's action. If the
		// match goes on to create a decision, the tombstone tells
		// onDecision not to count that decision again.
		// A campaign's clients are source addresses: a correlation-scoped
		// scenario (one agent framework behind many rotating addresses)
		// still counts each address as a client. The tombstone is keyed by
		// the decision's own scope and value.
		scope, _ := ScopeOf(m.Key.Kind)
		who := m.ClientIP
		if who == "" {
			who = campaignClient(scope, m.Key.Val)
		}
		o.camp.Observe(who, m.Scenario, m.ASN, m.JA4, "")
		if createsDecision(m) {
			if at, ok := partAt(m); ok {
				o.fingerprints.put(campaignClient(decision.ScopeClient, decision.ClientValue(at, m.Part)), m.Scenario)
			}
			o.fingerprints.put(campaignClient(scope, m.Key.Val), m.Scenario)
			for _, a := range m.From {
				o.fingerprints.put(campaignClient(decision.ScopeClient, decision.ClientValue(a, m.Key.Val)), m.Scenario)
			}
		}
	}
	if m.Action != "log" || o.dlog == nil {
		return
	}
	o.dlog.Log(observe.DecisionEvent{Time: m.Time, Kind: "detection", Action: "log", Outcome: "scenario_match", Shadow: true,
		Scenario: m.Scenario, Origin: decision.OriginScenario, ClientIP: o.ip(m.ClientIP), ASN: m.ASN, JA4: m.JA4, Path: m.Path})
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// onAlert turns component alerts (rollback) into notifications.
func (o *ObservabilityService) onAlert(a observe.Alert) {
	r := o.rules.Load()
	switch a.Name {
	case "rollback_tripped":
		if r.RollbackTriggered {
			o.alerts.Update(observe.Condition{Rule: "rollback_triggered", Firing: true, Severity: "critical", Summary: a.Message})
		}
	case "rollback_resumed":
		o.alerts.Update(observe.Condition{Rule: "rollback_triggered", Firing: false, Summary: a.Message})
	}
}

// rollbackMessage says that enforcement is off, why, and what to do about it.
func rollbackMessage(reason string) string {
	return "Bindii stopped enforcing: " + reason + ". To enforce again: bindii rollout resume"
}

// Start begins the periodic rule evaluation.
func (o *ObservabilityService) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	o.cancel = cancel
	o.wg.Add(1)
	go func() { defer o.wg.Done(); o.evaluate(ctx) }()
}

// evaluate checks the alert rules every 15 seconds.
func (o *ObservabilityService) evaluate(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	var lastFile, lastSys, lastErr uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		o.EvaluateRules()
		if o.dlog != nil {
			_, d, e := o.dlog.Stats()
			sd := o.dlog.SyslogDropped()
			if d > lastFile {
				mDecisionLogDrops.Add(float64(d-lastFile), "file")
				lastFile = d
			}
			if sd > lastSys {
				mDecisionLogDrops.Add(float64(sd-lastSys), "syslog")
				lastSys = sd
			}
			if e > lastErr {
				mDecisionLogErrors.Add(float64(e - lastErr))
				lastErr = e
			}
		}
	}
}

// EvaluateRules checks every enabled rule once (exported for tests).
func (o *ObservabilityService) EvaluateRules() {
	r := o.rules.Load()
	none := map[string]bool{}
	if r.CampaignDetected.Enabled {
		o.alerts.Update(o.camp.Evaluate())
	} else {
		o.alerts.ResolveMissing("campaign_detected", none) // a rule turned off stops alerting
	}
	if err := o.s.dbErr; err != nil {
		o.alerts.Update(observe.Condition{Rule: "decision_database_unavailable", Firing: true, Severity: "critical",
			Summary: "Bindii runs without its decision database, so stored decisions are not enforced: " + observe.Sanitise(err.Error(), 256)})
	} else if o.s.db != nil {
		c := observe.Condition{Rule: "decision_database_unavailable", Severity: "high"}
		if err := o.s.db.Failing(); err != nil {
			c.Firing, c.Summary = true, "Decisions are not being saved, and new ones are lost if Bindii stops: "+observe.Sanitise(err.Error(), 256)
		}
		o.alerts.Update(c)
	}
	if r.CircuitBreakerOpen {
		st := o.s.engine.Stats()
		// A breaker that opened and closed between two evaluations still
		// alerts (it tripped: requests went uninspected).
		trips := st.BreakerTrips
		tripped := trips > o.lastTrips.Swap(trips)
		open := st.CircuitOpen || tripped
		c := observe.Condition{Rule: "circuit_breaker_open", Firing: open, Severity: "high"}
		if open {
			c.Summary = "Inspection failed too often and is suspended for a while. Until then requests pass without it"
			if o.s.engine.Settings().FailClosed {
				c.Severity = "critical"
				c.Summary = "Inspection failed too often and is suspended for a while. Until then Bindii refuses all requests (inspection.fail_mode: closed)"
			}
		}
		o.alerts.Update(c)
	} else {
		o.alerts.ResolveMissing("circuit_breaker_open", none)
	}
	if r.RollbackTriggered && o.s.gate != nil {
		// The event alone would be announced once, and lost if the receiver
		// happened to be down.
		st := o.s.gate.Breaker.State()
		c := observe.Condition{Rule: "rollback_triggered", Firing: st.Tripped, Severity: "critical", Summary: "Enforcement resumed"}
		if st.Tripped {
			c.Summary = rollbackMessage(observe.Sanitise(st.Reason, 256))
		}
		o.alerts.Update(c)
	} else {
		o.alerts.ResolveMissing("rollback_triggered", none)
	}
	now := time.Now()
	if d := r.FeedUpdateFailedFor.D(); d <= 0 || o.s.feeds == nil {
		o.alerts.ResolveMissing("feed_update_failed", none)
	} else {
		present := map[string]bool{}
		defer o.alerts.ResolveMissing("feed_update_failed", present)
		for name, st := range o.s.feeds.Updater.ActiveSources() {
			present[name] = true
			firing := !st.FailingSince.IsZero() && now.Sub(st.FailingSince) >= d
			c := observe.Condition{Rule: "feed_update_failed", Key: name, Firing: firing, Severity: "medium"}
			if firing {
				c.Summary = fmt.Sprintf("feed %s has failed to update for %s: %s", name, now.Sub(st.FailingSince).Round(time.Minute),
					observe.Sanitise(st.LastError, 256))
			}
			o.alerts.Update(c)
		}
	}
	if d := r.BouncerMissingFor.D(); d <= 0 || o.s.keys == nil {
		o.alerts.ResolveMissing("bouncer_missing", none)
	} else {
		if list, err := o.s.keys.List(context.Background()); err == nil {
			present := map[string]bool{}
			defer o.alerts.ResolveMissing("bouncer_missing", present)
			for _, b := range list {
				present[b.Name] = true
				if b.Perm != decision.PermRead || b.LastSeen.IsZero() {
					continue // admin clients and never-connected bouncers are not monitored
				}
				// While Bindii was down, none could reach it, and they need a
				// while to come back.
				since := b.LastSeen
				if since.Before(o.started) {
					since = o.started
				}
				missing := now.Sub(since) >= max(d, o.contact)
				c := observe.Condition{Rule: "bouncer_missing", Key: b.Name, Firing: missing, Severity: "high"}
				if missing {
					c.Summary = fmt.Sprintf("bouncer %s has not called the Decision API for %s", b.Name, now.Sub(b.LastSeen).Round(time.Second))
				}
				o.alerts.Update(c)
			}
		}
	}
}

// Reload applies hot-reloadable settings.
func (o *ObservabilityService) Reload(cfg *config.Config) {
	if o == nil {
		return
	}
	oc := cfg.Observability
	o.dlog.SetFormat(oc.DecisionsLog.Format)
	if o.tracing != nil {
		o.tracing.SetSampleRatio(oc.Tracing.SampleRatio)
		o.propagate.Store(oc.Tracing.PropagateUpstream)
	}
	if targets, err := webhookTargets(oc.Alerts); err == nil {
		o.hooks.SetHosts(oc.Alerts.AllowedHosts, oc.Alerts.PrivateHosts)
		o.hooks.SetTargets(targets)
	} else {
		o.log.Error("alert webhooks not reloaded", "error", err.Error())
	}
	o.alerts.SetRepeat(oc.Alerts.RepeatInterval.D())
	cr := oc.Alerts.Rules.CampaignDetected
	o.camp.SetOptions(observe.CampaignOptions{Window: cr.Window.D(), MinDistinctClients: cr.MinDistinctClients, MinDecisions: cr.MinDecisions})
	rules := oc.Alerts.Rules
	o.rules.Store(&rules)
	if !rules.RollbackTriggered {
		o.alerts.ResolveMissing("rollback_triggered", map[string]bool{})
	}
	o.applyPrivacy(cfg)
}

func (o *ObservabilityService) applyPrivacy(cfg *config.Config) {
	if !cfg.Privacy.HashClientIP {
		o.hasher.Store(nil)
		return
	}
	h := observe.NewIPHasher(o.secret)
	if h == nil {
		// Never fall back to plain addresses: without a secret, hash with
		// a random per-process key (stable until restart).
		if o.randKey == nil {
			o.randKey = make([]byte, 32)
			_, _ = rand.Read(o.randKey)
		}
		h = observe.NewIPHasher(o.randKey)
		o.log.Warn("privacy.hash_client_ip has no deployment secret; client hashes change on restart")
	}
	o.hasher.Store(h)
}

// ReopenLogs reopens the decision log file (SIGHUP).
func (o *ObservabilityService) ReopenLogs() {
	if o != nil {
		o.dlog.Reopen()
	}
}

// Close stops everything and flushes logs and traces.
func (o *ObservabilityService) Close(ctx context.Context) error {
	if o == nil {
		return nil
	}
	o.closed.Store(true) // hooks registered on the server become no-ops
	if o.cancel != nil {
		o.cancel()
	}
	o.wg.Wait()
	obsInstancesMu.Lock()
	delete(obsInstances, o)
	obsInstancesMu.Unlock()
	if o.unsubAlerts != nil {
		o.unsubAlerts()
	}
	if o.camp != nil {
		o.camp.Close()
	}
	// Side by side: both wait for others, and the time is limited.
	var hooks sync.WaitGroup
	if o.hooks != nil {
		hooks.Add(1)
		go func() { defer hooks.Done(); o.hooks.Close() }()
	}
	var errs []error
	if err := o.dlog.Close(); err != nil {
		errs = append(errs, err)
	}
	hooks.Wait()
	if err := o.tracing.Shutdown(ctx); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return fmt.Errorf("observability: %v", errs)
	}
	return nil
}

// tracerAdapter implements Tracer over observe.Tracing.
type tracerAdapter struct{ o *ObservabilityService }

func (t tracerAdapter) StartRequest(ctx context.Context, r *http.Request) (context.Context, func(rc *RequestContext)) {
	route := t.o.s.routeFor(r)
	trusted := t.o.s.Capture.Trusted.Contains(remoteAddr(r))
	ctx, span := t.o.tracing.StartRequest(ctx, r, route, t.o.propagate.Load(), trusted)
	return ctx, func(rc *RequestContext) {
		span.SetAttributes(attribute.Int("http.response.status_code", rc.Response.Status))
		if rc.Intended.Kind.Enforcing() || rc.Intended.Kind == ActionDecoy {
			span.SetAttributes(attribute.Bool(observe.AttrDecision, true),
				attribute.String("bindii.action", rc.Intended.Kind.String()),
				attribute.String("bindii.outcome", rc.Rollout),
				attribute.String("bindii.scenario", observe.Sanitise(rc.Intended.Scenario, 128)))
		}
		if rc.Response.Status >= 500 {
			span.SetStatus(codes.Error, http.StatusText(rc.Response.Status))
		}
		span.End()
	}
}

func (t tracerAdapter) StartStage(ctx context.Context, name string) (context.Context, func(error)) {
	return t.o.tracing.StartStage(ctx, name)
}

func remoteAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}
