package proxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/deception"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/logging"
)

// Stage is one step of request inspection. Stages run in order on the
// request goroutine and must honour ctx, whose deadline is the end of the
// request's inspection budget: the engine cannot pre-empt a stage, so a
// stage that ignores ctx delays the request until it returns. A completed
// result counts even when it is late; the stages after it are skipped. A
// stage that gives up returns ctx.Err(). Stages must not block on I/O.
type Stage interface {
	Name() string
	// Process may annotate rc, or return an Action. Returning a non-nil
	// error counts as an internal inspection error.
	Process(ctx context.Context, rc *RequestContext) (Action, error)
}

// BodyStage is implemented by stages that inspect the request body. When
// any active stage needs the body, the engine reads the bounded body prefix
// before the inspection budget starts, so slow uploads do not count against
// the budget. Stages that call InspectBody without declaring this pay for
// the read inside the budget.
type BodyStage interface {
	NeedsBody() bool
}

// StageFunc adapts a function to Stage.
type StageFunc struct {
	N    string
	F    func(ctx context.Context, rc *RequestContext) (Action, error)
	Body bool // the stage reads the request body
}

// NeedsBody implements BodyStage.
func (s StageFunc) NeedsBody() bool { return s.Body }

// Name implements Stage.
func (s StageFunc) Name() string { return s.N }

// Process implements Stage.
func (s StageFunc) Process(ctx context.Context, rc *RequestContext) (Action, error) {
	return s.F(ctx, rc)
}

// Tracer instruments requests (OpenTelemetry). StartRequest returns a
// context carrying the request span; StartStage returns a function that
// ends the stage's child span. Nil means tracing is off.
type Tracer interface {
	StartRequest(ctx context.Context, r *http.Request) (context.Context, func(rc *RequestContext))
	StartStage(ctx context.Context, name string) (context.Context, func(err error))
}

// StageTimer records the duration of each inspection stage (metrics).
type StageTimer func(stage string, d time.Duration)

// Observer is notified after each response completes. Observers run on the
// request goroutine and must be fast; heavy work belongs on a queue. They
// must not retain rc after returning.
type Observer interface {
	Observe(rc *RequestContext)
}

// ObserverFunc adapts a function to Observer.
type ObserverFunc func(rc *RequestContext)

// Observe implements Observer.
func (f ObserverFunc) Observe(rc *RequestContext) { f(rc) }

// Responder writes the response for an enforced action.
type Responder func(w http.ResponseWriter, r *http.Request, rc *RequestContext)

// Resolver computes the client identity for a request.
type Resolver func(r *http.Request) identity.Client

// Settings are the reloadable inspection settings. A request uses the
// settings that were current when it arrived.
type Settings struct {
	Budget         time.Duration
	FailClosed     bool
	MaxBodyInspect int64
	ErrorThreshold int
	Window         time.Duration
	Cooldown       time.Duration
	// Shadow records enforcing actions without applying them. It applies
	// only when no rollout gate is registered; the gate otherwise decides.
	// Without a gate, only mode: enforce enforces (canary needs the gate,
	// so it fails safe to shadow).
	Shadow bool
}

// SettingsFromConfig derives engine settings from configuration.
func SettingsFromConfig(c *config.Config) Settings {
	cb := c.Inspection.CircuitBreaker
	return Settings{
		Budget:         c.Inspection.Budget.D(),
		FailClosed:     c.Inspection.FailMode == config.FailClosed,
		MaxBodyInspect: int64(c.Proxy.MaxRequestBodyInspect),
		ErrorThreshold: cb.ErrorThreshold,
		Window:         cb.Window.D(),
		Cooldown:       cb.Cooldown.D(),
		Shadow:         c.Mode != config.ModeEnforce,
	}
}

// Stats are counters exposed for metrics.
type Stats struct {
	Requests         uint64
	BudgetExceeded   uint64
	InspectionErrors uint64
	Panics           uint64
	BreakerTrips     uint64
	CircuitOpen      bool
	Enforced         uint64
	ShadowActions    uint64
}

// Engine is the request pipeline shared by the reverse proxy and the
// embeddable middleware.
type Engine struct {
	log        *slog.Logger
	settings   atomic.Pointer[Settings]
	stages     atomic.Pointer[[]Stage]
	observers  atomic.Pointer[[]Observer]
	resolver   atomic.Pointer[Resolver]
	strip      atomic.Pointer[func(*http.Request)]
	decoy      atomic.Pointer[DecoyResponder]
	failClosed atomic.Pointer[Responder]
	gate       atomic.Pointer[Gate]
	// challenge handles challenge passes and the solution endpoint.
	challenge  atomic.Pointer[ChallengeHandler]
	tracer     atomic.Pointer[Tracer]
	stageTimer atomic.Pointer[StageTimer]
	responders sync.Map // ActionKind -> Responder
	breaker    *breaker
	broken     brokenRequests
	gone       gonePages
	streams    streams
	readers    *slowReaders // nil in an application, whose server it is
	known      *knownEndpoints
	limiter    *logging.ErrorLimiter
	now        func() time.Time

	requests, budgetExceeded, inspectErrs, panics, enforced, shadowActs atomic.Uint64

	idPrefix  string
	idCounter atomic.Uint64
}

// NewEngine returns an engine with the given settings and no stages.
func NewEngine(s Settings, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{
		log:     log.With("component", "pipeline"),
		breaker: newBreaker(s.ErrorThreshold, s.Window, s.Cooldown),
		limiter: logging.NewErrorLimiter(10 * time.Second),
		known:   newKnownEndpoints(),
		now:     time.Now,
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	e.idPrefix = fmt.Sprintf("%08x", binary.BigEndian.Uint32(b[:]))
	e.Apply(s)
	e.SetStages(nil)
	e.observers.Store(&[]Observer{})
	r := Resolver(func(r *http.Request) identity.Client { return identity.FromRemoteAddr(r.RemoteAddr) })
	e.resolver.Store(&r)
	return e
}

// Apply swaps in new settings atomically.
func (e *Engine) Apply(s Settings) {
	if s.Budget <= 0 {
		s.Budget = time.Millisecond
	}
	cp := s
	e.settings.Store(&cp)
	e.breaker.configure(s.ErrorThreshold, s.Window, s.Cooldown)
}

// Settings returns the current settings.
func (e *Engine) Settings() Settings { return *e.settings.Load() }

// SetTracer installs (or, with nil, removes) request tracing.
func (e *Engine) SetTracer(t Tracer) {
	if t == nil {
		e.tracer.Store(nil)
		return
	}
	e.tracer.Store(&t)
}

// SetStageTimer installs the per-stage duration recorder.
func (e *Engine) SetStageTimer(f StageTimer) { e.stageTimer.Store(&f) }

// SetStages replaces the inspection stages.
func (e *Engine) SetStages(stages []Stage) {
	cp := append([]Stage(nil), stages...)
	e.stages.Store(&cp)
}

// AddStage appends a stage to the pipeline.
func (e *Engine) AddStage(st Stage) {
	for {
		old := e.stages.Load()
		next := append(append([]Stage(nil), (*old)...), st)
		if e.stages.CompareAndSwap(old, &next) {
			return
		}
	}
}

// AddObserver registers a post-response observer.
func (e *Engine) AddObserver(o Observer) {
	for {
		old := e.observers.Load()
		next := append(append([]Observer(nil), (*old)...), o)
		if e.observers.CompareAndSwap(old, &next) {
			return
		}
	}
}

// AddObserverFirst registers a post-response observer that runs before the
// others, which then know what it finds.
func (e *Engine) AddObserverFirst(o Observer) {
	for {
		old := e.observers.Load()
		next := append([]Observer{o}, (*old)...)
		if e.observers.CompareAndSwap(old, &next) {
			return
		}
	}
}

// SetResolver replaces the client identity resolver.
func (e *Engine) SetResolver(r Resolver) {
	if r != nil {
		e.resolver.Store(&r)
	}
}

// SetHeaderStripper registers a function that removes headers which must
// never be forwarded (for example a load balancer's JA4 header). It runs on
// every request after identity resolution, including when inspection is
// skipped.
func (e *Engine) SetHeaderStripper(f func(*http.Request)) {
	if f != nil {
		e.strip.Store(&f)
	}
}

// DecoyResponder serves decoy content; shadow reports shadow mode.
type DecoyResponder func(w http.ResponseWriter, r *http.Request, rc *RequestContext, shadow bool, next http.Handler)

// SetDecoyResponder registers the decoy responder.
func (e *Engine) SetDecoyResponder(f DecoyResponder) {
	if f != nil {
		e.decoy.Store(&f)
	}
}

// ChallengeHandler lets clients pass challenge actions.
type ChallengeHandler interface {
	// Passed reports whether the request carries a valid challenge pass.
	Passed(r *http.Request, rc *RequestContext) bool
	// Intercept handles the challenge solution endpoint. It reports false
	// for other requests.
	Intercept(w http.ResponseWriter, r *http.Request, rc *RequestContext) bool
}

// SetChallengeHandler registers the challenge handler.
func (e *Engine) SetChallengeHandler(h ChallengeHandler) {
	if h != nil {
		e.challenge.Store(&h)
	}
}

// SetGate registers the rollout gate, the final decision step.
func (e *Engine) SetGate(g Gate) {
	if g != nil {
		e.gate.Store(&g)
	}
}

// SetFailClosedResponder sets the response for fail-closed rejections.
func (e *Engine) SetFailClosedResponder(f Responder) {
	if f != nil {
		e.failClosed.Store(&f)
	}
}

// AddStageFirst inserts a stage at the front of the pipeline.
func (e *Engine) AddStageFirst(st Stage) {
	for {
		old := e.stages.Load()
		next := append([]Stage{st}, (*old)...)
		if e.stages.CompareAndSwap(old, &next) {
			return
		}
	}
}

// SetResponder registers how an enforced action kind is answered.
func (e *Engine) SetResponder(k ActionKind, r Responder) { e.responders.Store(k, r) }

// Stats returns a snapshot of the counters.
func (e *Engine) Stats() Stats {
	return Stats{
		Requests:         e.requests.Load(),
		BudgetExceeded:   e.budgetExceeded.Load(),
		InspectionErrors: e.inspectErrs.Load(),
		Panics:           e.panics.Load(),
		BreakerTrips:     e.breaker.trips.Load(),
		CircuitOpen:      e.breaker.isOpen(e.now()),
		Enforced:         e.enforced.Load(),
		ShadowActions:    e.shadowActs.Load(),
	}
}

type rcKey struct{}

// FromContext returns the RequestContext for a request being handled by
// the engine. It returns false once the request has completed, even if
// ctx is still referenced elsewhere.
func FromContext(ctx context.Context) (*RequestContext, bool) {
	h, ok := ctx.Value(rcKey{}).(*rcHolder)
	if !ok {
		return nil, false
	}
	rc := h.rc.Load()
	return rc, rc != nil
}

// Handler wraps next with the inspection pipeline.
func (e *Engine) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.serve(w, r, next)
	})
}

func (e *Engine) newRequestID() string {
	n := e.idCounter.Add(1)
	var b [24]byte
	out := append(b[:0], e.idPrefix...)
	out = strconv.AppendUint(out, n, 16)
	return string(out)
}

// reasonPassed is why a request that is challenged goes through.
const reasonPassed = "challenge_passed"

func (e *Engine) serve(w http.ResponseWriter, r *http.Request, next http.Handler) {
	s := e.settings.Load()
	start := e.now()
	e.requests.Add(1)

	rc := acquireContext()
	defer releaseContext(rc)
	rc.ReceivedAt = start
	rc.RequestID = e.newRequestID()
	rc.Request = r
	rc.maxBody = s.MaxBodyInspect
	rc.holder = &rcHolder{}
	rc.holder.rc.Store(rc)
	if t := e.tracer.Load(); t != nil {
		ctx, end := (*t).StartRequest(r.Context(), r)
		r = r.WithContext(ctx)
		rc.Request = r
		defer end(rc)
	}
	if e.breaker.isOpen(start) {
		// Identity resolution is part of inspection: skip it with the rest.
		rc.Client = identity.FromRemoteAddr(r.RemoteAddr)
		rc.BreakerOpen = true
	} else {
		e.resolve(r, rc)
	}

	if f := e.strip.Load(); f != nil {
		(*f)(r)
	}
	r = r.WithContext(context.WithValue(logging.WithRequestID(r.Context(), rc.RequestID), rcKey{}, rc.holder))
	rc.Request = r
	// The writer is allocated per request, not pooled, because frameworks
	// (and handlers) may keep a reference to it after serve returns.
	rw := &respWriter{w: w, http10: !r.ProtoAtLeast(1, 1), now: e.now}
	if e.readers != nil && r.ProtoMajor == 2 {
		conn, _ := r.Context().Value(watchedKey{}).(*watchedConn)
		name := identity.HostName(rc.Client.IP)
		e.readers.response(rw, func() string { return name }, conn)
	}
	ch := e.challenge.Load()
	if ch != nil && (*ch).Intercept(rw, r, rc) {
		rw.pending.last(rw)
		return
	}

	if r.URL.Opaque != "" {
		// "GET x:http://app/.env" has no path to inspect, but would reach
		// the upstream as one. No HTTP client sends this.
		rc.InspectErr = errBadTarget
	}
	body := r.Body
	e.inspect(r.Context(), s, rc)
	r = rc.Request // a stage may have replaced the body

	rw.body, _ = body.(*timedBody)
	rc.timed = rw.body
	if leavesForGood(r, rc.Client) {
		rw.client = r.Context()
	}
	rc.writer = rw
	rw.streams, rw.rc = &e.streams, rc

	// Observers see every request, also when the handler panics: the reverse
	// proxy does when a client goes away during the response, and a client
	// could otherwise probe without leaving a trace. Nor has one to take the
	// response: they see the request once it has not for a while.
	completed := false
	record := func(early bool) {
		status := rw.finalStatus()
		if !completed && !rw.wroteHeader && !rw.hijacked {
			status = http.StatusInternalServerError
		}
		if rc.abandoned || rc.FromApp && rw.nobodySaw() {
			status = 0
		}
		rc.resp = ResponseMeta{Status: status, Bytes: rw.bytes, Duration: e.now().Sub(start), Type: rw.contentType, Location: rw.location}
		if !early { // or the handler may be about to change them
			rc.resp.Type, rc.resp.Location = rw.Header().Get("Content-Type"), rw.Header().Get("Location")
		}
		rc.resp.answered = rc.resp.Duration
		if !rw.began.IsZero() {
			rc.resp.answered = rw.began.Sub(start)
		}
		if rc.FromApp {
			rc.useKeptBody()
			rc.resp.Broken, rc.resp.Worked = e.broken.note(rc, status, start)
			gone, had := e.gone.note(rc, status, start)
			rc.resp.Broken, rc.resp.Had = rc.resp.Broken || gone, had
			rc.resp.Known = e.known.note(rc, status)
		}
		if rw.bytes == 0 && !early {
			if sz, ok := w.(interface{ Size() int }); ok && sz.Size() > 0 {
				rc.resp.Bytes = int64(sz.Size())
			}
		}
		for _, o := range *e.observers.Load() {
			e.observe(o, rc)
		}
	}
	rw.pending.note = func() {
		defer func() { // nothing else would recover here
			if p := recover(); p != nil {
				e.panics.Add(1)
				if e.limiter.Allow("record-panic") {
					e.log.Error("recording a request panicked", "panic", fmt.Sprint(p))
				}
			}
		}()
		record(true)
	}
	defer func() {
		if rw.stream != nil {
			e.streams.leave(rw.stream)
		}
		noted := rw.pending.noted()
		rc.writer = nil
		if rc.body != nil {
			rc.body.finish()
		}
		if !noted {
			record(false)
		}
		rw.pending.last(rw)
	}()

	switch {
	case errors.Is(rc.InspectErr, errBadTarget):
		rc.Applied = Action{Kind: ActionBlock, Status: http.StatusBadRequest, Reason: "bad_request_target"}
		writeGeneric(rw, http.StatusBadRequest)
	case errors.Is(rc.InspectErr, errSlowClient):
		rc.Applied = Action{Kind: ActionBlock, Status: http.StatusRequestTimeout, Reason: "slow_request_body"}
		writeGeneric(rw, http.StatusRequestTimeout)
	case errors.Is(rc.InspectErr, ErrClientBody):
		rc.Applied = Action{Kind: ActionBlock, Status: http.StatusBadRequest, Reason: "bad_request_body"}
		writeGeneric(rw, http.StatusBadRequest)
	case (rc.BreakerOpen || rc.BudgetExceeded || rc.InspectErr != nil) && s.FailClosed:
		rc.Applied = Action{Kind: ActionBlock, Status: http.StatusServiceUnavailable, Reason: "inspection_unavailable"}
		if f := e.failClosed.Load(); f != nil {
			(*f)(rw, r, rc)
		} else {
			writeGeneric(rw, http.StatusServiceUnavailable)
		}
	default:
		gated := e.applyGate(s, rc)
		switch {
		case gated.Kind == ActionDecoy:
			rc.Applied = gated
			if f := e.decoy.Load(); f != nil {
				(*f)(rw, r, rc, gated.Shadow, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					rc.FromApp = true
					next.ServeHTTP(w, r)
				}))
			} else {
				rc.FromApp = true
				next.ServeHTTP(rw, r)
			}
		case gated.Kind == ActionChallenge && !gated.Shadow && ch != nil && (*ch).Passed(r, rc):
			// A solved challenge lets the client through; the decision is
			// still recorded.
			rc.Applied = Action{Kind: ActionLog, Reason: reasonPassed, Scenario: gated.Scenario}
			rc.FromApp = true
			next.ServeHTTP(rw, r)
		case gated.Kind.Enforcing() && !gated.Shadow:
			rc.Applied = gated
			e.enforced.Add(1)
			e.respond(rw, r, rc)
		default:
			if gated.Kind.Enforcing() {
				e.shadowActs.Add(1)
				rc.Applied = Action{Kind: ActionLog, Reason: gated.Reason, Scenario: gated.Scenario, Shadow: true}
			} else {
				rc.Applied = gated
			}
			rc.FromApp = true
			next.ServeHTTP(rw, r)
		}
	}

	completed = true
}

// leavesForGood reports that once the context of r is cancelled, no response
// can reach its client. That is so in HTTP/2, and behind a trusted proxy.
// Otherwise the client may only have stopped sending: it can still read what
// the application answers, which must then be recorded.
func leavesForGood(r *http.Request, c identity.Client) bool {
	return r.ProtoMajor >= 2 || c.IPSource == identity.SourceXForwardedFor || c.IPSource == identity.SourceForwarded
}

var errBadTarget = errors.New("request target has no path")

// applyGate runs the rollout gate on the intended action. Without a gate,
// Settings.Shadow decides. A failing gate fails safe: the action is
// recorded as shadow.
func (e *Engine) applyGate(s *Settings, rc *RequestContext) (a Action) {
	a = rc.Intended
	g := e.gate.Load()
	if g == nil {
		if s.Shadow && !a.EnforceInShadow {
			a.Shadow = true
		}
		return a
	}
	defer func() {
		if p := recover(); p != nil {
			e.panics.Add(1)
			a = rc.Intended
			a.Shadow = true
			rc.Rollout = OutcomeGateError
			e.internalError(fmt.Errorf("%w: rollout gate: %v", errStagePanic, p), "rollout-gate")
		}
	}()
	return (*g).Apply(rc, a)
}

// resolve fills rc.Client. Resolvers parse attacker-controlled input, so a
// panic is contained and counted as an internal error.
func (e *Engine) resolve(r *http.Request, rc *RequestContext) {
	defer func() {
		if p := recover(); p != nil {
			e.panics.Add(1)
			rc.Client = identity.FromRemoteAddr(r.RemoteAddr)
			err := fmt.Errorf("%w: resolver: %v", errStagePanic, p)
			rc.InspectErr = err
			e.internalError(err, "resolver")
		}
	}()
	rc.Client = (*e.resolver.Load())(r)
}

func (e *Engine) internalError(err error, where string) {
	e.inspectErrs.Add(1)
	s := e.settings.Load()
	if e.breaker.record(e.now()) {
		e.log.Error("inspection circuit breaker opened; inspection skipped until cooldown ends",
			"threshold", s.ErrorThreshold, "window", s.Window.String(), "cooldown", s.Cooldown.String())
	} else if e.limiter.Allow("stage-error") {
		e.log.Warn("inspection stage failed", "stage", where, "error", err.Error())
	}
}

func (e *Engine) observe(o Observer, rc *RequestContext) {
	defer func() {
		if p := recover(); p != nil {
			e.panics.Add(1)
			if e.limiter.Allow("observer-panic") {
				e.log.Error("observer panicked", "panic", fmt.Sprint(p))
			}
		}
	}()
	o.Observe(rc)
}

// inspect runs the stages within the budget. It never panics.
//
// Failing open skips the inspection that is left; it does not undo what is
// already decided. Actions of completed stages stand when a later stage
// overruns or fails, and a stage that completes late still counts: the time
// is spent, and its result is no less correct. Only a stage that fails, or
// gives up when its context expires, contributes nothing. A blocked client
// could otherwise get through by making inspection slow.
func (e *Engine) inspect(ctx context.Context, s *Settings, rc *RequestContext) {
	stages := *e.stages.Load()
	if len(stages) == 0 || rc.BreakerOpen || rc.InspectErr != nil {
		return
	}
	// The bounded body prefix is pre-read only when the length is known
	// (Content-Length > 0): the whole body is already on its way, so the
	// read cannot stall. Streaming bodies (chunked uploads, gRPC, HTTP/2
	// streams without a length) are never buffered, so a client waiting on
	// the server cannot deadlock; body stages then see no body, but observers
	// do.
	if r := rc.Request; r != nil && r.ContentLength != 0 {
		for _, st := range stages {
			if bs, ok := st.(BodyStage); ok && bs.NeedsBody() {
				if r.ContentLength < 0 {
					rc.keepBody() // for the observers
				} else if _, err := rc.InspectBody(); err != nil {
					rc.InspectErr = err
					return
				}
				break
			}
		}
	}
	// The budget starts after any body prefix read.
	deadline := e.now().Add(s.Budget)
	sctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	tracer, timer := e.tracer.Load(), e.stageTimer.Load()
	for _, st := range stages {
		stageStart := e.now()
		stx := sctx
		var endSpan func(error)
		if tracer != nil {
			stx, endSpan = (*tracer).StartStage(sctx, st.Name())
		}
		a, err := e.runStage(stx, st, rc)
		if endSpan != nil {
			endSpan(err)
		}
		if timer != nil {
			(*timer)(st.Name(), e.now().Sub(stageStart))
		}
		overran := !e.now().Before(deadline)
		// Classify by cause first, timing second.
		switch {
		case err == nil:
			rc.Intended = stronger(rc.Intended, a)
			if !a.Shadow {
				rc.live = stronger(rc.live, a)
			}
			if a.Manual {
				rc.operator = stronger(rc.operator, a)
			}
			if a.EnforceInShadow {
				rc.always = stronger(rc.always, a)
			}
		case errors.Is(err, ErrClientBody):
			rc.InspectErr = err
			return
		case ctx.Err() != nil:
			// The client went away: nothing to count.
			return
		case errors.Is(err, context.DeadlineExceeded):
			// Exceeding the budget is a budget event, not an internal error.
			overran = true
		default:
			rc.InspectErr = err
			e.internalError(err, st.Name())
			return
		}
		if overran {
			rc.BudgetExceeded = true
			e.budgetExceeded.Add(1)
			if e.limiter.Allow("budget") {
				e.log.Warn("inspection budget exceeded; remaining stages skipped", "stage", st.Name(), "budget", s.Budget.String())
			}
			return
		}
	}
}

// stronger returns the action to apply after a stage asked for next. A
// decoy is final: it is served whatever later stages say, and they still
// run so that scoring records the hit.
func stronger(cur, next Action) Action {
	switch {
	case cur.Kind == ActionDecoy:
		return cur
	case next.Kind > cur.Kind:
		return next
	case next.Kind == cur.Kind && next.Kind != ActionAllow && cur.Shadow && !next.Shadow:
		return next
	}
	return cur
}

// errStagePanic wraps recovered panics.
var errStagePanic = errors.New("stage panicked")

func (e *Engine) runStage(ctx context.Context, st Stage, rc *RequestContext) (a Action, err error) {
	defer func() {
		if p := recover(); p != nil {
			e.panics.Add(1)
			a = Action{}
			err = fmt.Errorf("%w: %s: %v", errStagePanic, st.Name(), p)
		}
	}()
	return st.Process(ctx, rc)
}

func (e *Engine) respond(w *respWriter, r *http.Request, rc *RequestContext) {
	if v, ok := e.responders.Load(rc.Applied.Kind); ok {
		defer func() {
			if p := recover(); p != nil {
				e.panics.Add(1)
				e.internalError(fmt.Errorf("%w: responder: %v", errStagePanic, p), "responder")
				if !w.wroteHeader && !w.hijacked {
					writeGeneric(w, http.StatusForbidden)
				}
			}
		}()
		v.(Responder)(w, r, rc)
		return
	}
	status := rc.Applied.Status
	if status == 0 {
		status = http.StatusForbidden
	}
	writeGeneric(w, status)
}

// writeGeneric writes a uniform body that reveals nothing about the reason.
func writeGeneric(w http.ResponseWriter, status int) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	body := http.StatusText(status) + "\n"
	deception.SetLength(h, len(body))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}
