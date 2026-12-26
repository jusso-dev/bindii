package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/logging"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// AnnotationScoring is the RequestContext annotation key for the score.
const AnnotationScoring = "scoring"

// annotationEvent holds the request-time event so the observer can finish
// and enqueue it without rebuilding.
const annotationEvent = "scoring.event"

// ScoringSettingsFromConfig derives scoring settings from configuration.
func ScoringSettingsFromConfig(c *config.Config) scoring.Settings {
	s := scoring.DefaultSettings()
	sc := c.Scoring
	s.Enabled = sc.Enabled
	s.Keys = nil
	for _, k := range sc.Keys {
		if kk, ok := scoring.ParseKeyKind(k); ok {
			s.Keys = append(s.Keys, kk)
		}
	}
	w := sc.Weights
	s.Weights = scoring.Weights{
		ProbeMutateRetry: w.ProbeMutateRetry, PayloadMutation: w.PayloadMutation, ErrorFeedback: w.ErrorFeedback,
		Enumeration: w.Enumeration, MachineCadence: w.MachineCadence, DecoyHit: w.DecoyHit, CrossIP: w.CrossIP,
	}
	s.Thresholds = scoring.Thresholds{Challenge: sc.Thresholds.Challenge, Tarpit: sc.Thresholds.Tarpit, Block: sc.Thresholds.Block}
	s.SharedIPSessions = sc.SharedIP.MinSessions
	s.SharedIPUserAgents = sc.SharedIP.MinUserAgents
	s.IPOnlyCap = sc.SharedIP.IPOnlyCap
	return s
}

// ScoringStage scores each request, attaches the Result to
// RequestContext.Annotations["scoring"], and maps the score to an action
// using the thresholds. It also registers an observer that records the
// completed request asynchronously.
type ScoringStage struct {
	scenariosOn   atomic.Bool
	intel         atomic.Pointer[*IntelSet]
	engine        *scoring.Engine
	log           *slog.Logger
	sessionCookie func() string
	limiter       *logging.ErrorLimiter
	// exempt reports allowlisted clients (set by wireGate).
	exempt atomic.Pointer[func(identity.Client) bool]
}

// apart reports whether what the client does says nothing about others with
// its fingerprint, because it is allowlisted.
func (s *ScoringStage) apart(c identity.Client) bool {
	f := s.exempt.Load()
	return f != nil && c.CorrelationKey != "" && (*f)(c)
}

// NewScoringStage builds the stage. sessionCookie returns the configured
// session cookie name (reloadable); empty means use Authorization.
func NewScoringStage(e *scoring.Engine, sessionCookie func() string, log *slog.Logger) *ScoringStage {
	if log == nil {
		log = slog.Default()
	}
	return &ScoringStage{engine: e, log: log.With("component", "scoring"), sessionCookie: sessionCookie, limiter: logging.NewErrorLimiter(0)}
}

// Name implements Stage.
func (s *ScoringStage) Name() string { return "scoring" }

// NeedsBody implements BodyStage: the payload signature covers the body
// prefix. With scoring disabled the body is still read when scenarios run
// (they use the payload signature).
func (s *ScoringStage) NeedsBody() bool { return s.engine.Settings().Enabled || s.scenariosOn.Load() }

// Process implements Stage.
func (s *ScoringStage) Process(_ context.Context, rc *RequestContext) (Action, error) {
	if !s.engine.Settings().Enabled {
		if s.scenariosOn.Load() {
			rc.Annotations[annotationEvent] = s.buildEvent(rc)
		}
		return Action{}, nil
	}
	ev := s.buildEvent(rc)
	res := s.engine.Score(ev)
	if intel := s.intel.Load(); intel != nil {
		res = (*intel).apply(rc.Client, res, s.engine.Settings().Thresholds.Challenge)
	}
	rc.Annotations[AnnotationScoring] = res
	rc.Annotations[annotationEvent] = ev
	if ev.SessionKey != "" {
		rc.Annotations[annotationSession] = ev.SessionKey
	}
	act := s.engine.Action(res.Score)
	if act == "allow" {
		return Action{}, nil
	}
	kind, _ := ParseActionKind(act)
	reason := "behaviour_score"
	if len(res.Reasons) > 0 {
		reason = res.Reasons[0].Detector
	}
	return Action{Kind: kind, Reason: reason, Scenario: "bindii/behaviour-score"}, nil
}

// Observe implements Observer: completes the event with the response and
// enqueues it. It also logs non-zero scores, including in shadow mode.
func (s *ScoringStage) Observe(rc *RequestContext) {
	if !s.engine.Settings().Enabled {
		return
	}
	ev, ok := rc.Annotations[annotationEvent].(*scoring.Event)
	if !ok {
		// Inspection was skipped (breaker, budget); record behaviour
		// anyway so state stays accurate.
		ev = s.buildEvent(rc)
	}
	ev.SetStatus(rc.Response.Status)
	ev.SetAnswer(rc.Response.Type, rc.Response.Location)
	ev.Took = rc.Response.Duration
	ev.Broken, ev.Known = rc.Response.Broken, rc.Response.Known
	ev.RespBytes = rc.Response.Bytes
	ev.ByBindii = !rc.FromApp
	s.engine.Enqueue(*ev)

	if res, ok := rc.Annotations[AnnotationScoring].(scoring.Result); ok && res.Score > 0 {
		s.log.Info("behaviour score",
			"request_id", rc.RequestID,
			"score", res.Score,
			"top_key", res.TopKey.Kind.String(),
			"intended", rc.Intended.Kind.String(),
			"applied", rc.Applied.Kind.String(),
			"shadow", rc.Applied.Shadow,
			"reasons", res.Reasons,
			"path", ev.Path,
		)
	}
}

func (s *ScoringStage) buildEvent(rc *RequestContext) *scoring.Event {
	return buildEvent(rc, func(rc *RequestContext) string {
		return s.engine.SessionKey(sessionToken(rc.Request, s.sessionCookie()))
	}, s.apart)
}

// buildEvent builds the scoring event for a request. The event of a client
// that is apart does not carry its fingerprint, so that neither scores nor
// scenarios hold what, say, the operator's own scanner does against visitors
// who have the same browser.
func buildEvent(rc *RequestContext, sessionKey func(*RequestContext) string, apart func(identity.Client) bool) *scoring.Event {
	r := rc.Request
	ev := &scoring.Event{
		Time:        rc.ReceivedAt,
		Client:      rc.Client,
		Method:      truncMethod(r.Method),
		Host:        truncHost(r.Host),
		ContentType: scoring.MediaType(r.Header.Get("Content-Type")),
		AcceptsHTML: scoring.AcceptsHTML(r.Header.Get("Accept")),
		BrowserLike: scoring.IsBrowserLike(rc.Client.UserAgent),
	}
	if user, password, ok := r.BasicAuth(); ok {
		ev.SetBasicAuth(user, password)
	}
	// The body prefix was read before the budget by the engine.
	ev.SetText(scoring.RequestPath(r.URL), r.URL.RawQuery, rc.bodyPrefix)
	ev.SessionKey = sessionKey(rc)
	if apart(rc.Client) {
		ev.Client.CorrelationKey = ""
	}
	if d, ok := rc.Annotations[annotationDecoy].(bool); ok && d {
		ev.Decoy = true
	}
	return ev
}

// maxSessionToken bounds the token hashed for the session key. Browsers cap
// cookies at 4 KB and servers reject far shorter headers than this by
// default, so a longer value is not a session.
const maxSessionToken = 8 << 10

func sessionToken(r *http.Request, cookie string) string {
	tok := ""
	if cookie == "" {
		tok = r.Header.Get("Authorization")
	} else if c, err := r.Cookie(cookie); err == nil {
		tok = c.Value
	}
	if len(tok) > maxSessionToken {
		return ""
	}
	return tok
}

func truncMethod(m string) string {
	if len(m) > 16 {
		return m[:16]
	}
	return m
}

func truncHost(h string) string {
	h = h[:min(len(h), 255)]
	if i := strings.LastIndexByte(h, ':'); i > 0 { // a port, or part of an IPv6 address
		return hostName(h[:i]) + h[i:]
	}
	return hostName(h)
}

// ScoringService owns the scoring engine and its pipeline stage.
type ScoringService struct {
	Engine *scoring.Engine
	Stage  *ScoringStage
	cookie atomicString
}

// NewScoringService builds scoring from configuration and registers its
// stage and observer on the pipeline engine.
func NewScoringService(cfg *config.Config, pipeline *Engine, sessionSalt []byte, log *slog.Logger) *ScoringService {
	eng := scoring.NewEngine(ScoringSettingsFromConfig(cfg), scoring.Options{
		Store: scoring.StoreOptions{
			MaxEntries: cfg.Scoring.MaxEntries,
			MaxMemory:  int64(cfg.State.MaxMemoryMB) << 20 / 2, // half the state budget
		},
		QueueSize:   cfg.Scoring.QueueSize,
		Log:         log,
		SessionSalt: sessionSalt,
	})
	s := &ScoringService{Engine: eng}
	s.cookie.Store(cfg.Scoring.SessionCookie)
	s.Stage = NewScoringStage(eng, s.cookie.Load, log)
	pipeline.AddStage(s.Stage)
	pipeline.AddObserver(s.Stage)
	return s
}

// Apply updates reloadable scoring settings.
func (s *ScoringService) Apply(cfg *config.Config) {
	s.Engine.Apply(ScoringSettingsFromConfig(cfg))
	s.cookie.Store(cfg.Scoring.SessionCookie)
}

// Close drains queued events.
func (s *ScoringService) Close(ctx context.Context) error { return s.Engine.Close(ctx) }

// SessionSalt derives the session-token hashing salt from the deployment
// secret, so session keys agree across replicas and never reveal tokens.
func SessionSalt(secret []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("bindii-session-salt"))
	return m.Sum(nil)
}
