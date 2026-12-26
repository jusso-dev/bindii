package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/decision"
)

// Options configure the Admin API.
type Options struct {
	Backend Backend
	// Token is required on TCP connections (Authorization: Bearer). It is
	// never required on the Unix socket, whose permissions are the
	// access control.
	Token string
	Audit *AuditLog
	// UI serves the read-only dashboard at /ui/.
	UI        bool
	Log       *slog.Logger
	Keepalive time.Duration
	// MaxStreams bounds concurrent event streams (UI clients).
	MaxStreams int
	Now        func() time.Time
}

// API is the Admin API handler set.
type API struct {
	o           Options
	log         *slog.Logger
	streams     atomic.Int64
	deniedTotal *rateLimit
	loginFails  *failLimit    // a failed sign-in blocks the address for a second
	bearerFails *failLimit    // so do wrong bearer tokens, after a few
	seq         atomic.Uint64 // audit record pairing
	// done closes open event streams when the server shuts down.
	done     chan struct{}
	doneOnce sync.Once
}

// Shutdown ends open event streams so a graceful stop is not held up by
// connected dashboards. Register it with http.Server.RegisterOnShutdown.
func (a *API) Shutdown() { a.doneOnce.Do(func() { close(a.done) }) }

// New returns the Admin API.
func New(o Options) *API {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Keepalive <= 0 {
		o.Keepalive = 15 * time.Second
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = 20
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	a := &API{o: o, log: o.Log.With("component", "admin-api"), deniedTotal: &rateLimit{per: 20, daily: 10000, now: o.Now},
		loginFails: newFailLimit(o.Now, 0), bearerFails: newFailLimit(o.Now, 10), done: make(chan struct{})}
	a.seq.Store(uint64(o.Now().UnixNano())) // #nosec G115 -- monotonic seed, unique across restarts
	return a
}

type ctxKey int

const (
	ctxSocket ctxKey = iota
	ctxPeer
)

// ConnContext marks requests that arrived on the Unix socket and records
// the peer's identity. Install it as http.Server.ConnContext on the socket
// server only.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	ctx = context.WithValue(ctx, ctxSocket, true)
	return context.WithValue(ctx, ctxPeer, peerIdentity(c))
}

func onSocket(r *http.Request) bool {
	v, _ := r.Context().Value(ctxSocket).(bool)
	return v
}

// caller names who made a request, for the audit log.
func caller(r *http.Request) string {
	if onSocket(r) {
		if p, ok := r.Context().Value(ctxPeer).(string); ok {
			return p
		}
		return "socket"
	}
	return "token from " + r.RemoteAddr
}

// Register adds the Admin API (and the UI, when enabled) to mux.
func (a *API) Register(mux *http.ServeMux) {
	ro := func(h http.HandlerFunc) http.HandlerFunc { return a.auth(h) }
	rw := func(op string, h func(http.ResponseWriter, *http.Request) (map[string]any, error)) http.HandlerFunc {
		return a.authAudited(op, a.mutating(op, h))
	}
	mux.HandleFunc("GET /admin/v1/status", ro(a.status))
	mux.HandleFunc("GET /admin/v1/decisions", ro(a.listDecisions))
	mux.HandleFunc("POST /admin/v1/decisions", rw("decision.add", a.addDecision))
	mux.HandleFunc("DELETE /admin/v1/decisions/{id}", rw("decision.delete", a.deleteDecision))
	mux.HandleFunc("DELETE /admin/v1/decisions", rw("decision.delete", a.deleteDecisionsByValue))
	mux.HandleFunc("GET /admin/v1/inspect/{key}", ro(a.inspect))
	mux.HandleFunc("GET /admin/v1/scenarios", ro(a.scenarios))
	mux.HandleFunc("POST /admin/v1/scenarios/reload", rw("scenarios.reload", a.reloadScenarios))
	mux.HandleFunc("GET /admin/v1/feeds", ro(a.feeds))
	mux.HandleFunc("POST /admin/v1/feeds/update", rw("feeds.update", a.updateFeeds))
	mux.HandleFunc("POST /admin/v1/feeds/rollback", rw("feeds.rollback", a.rollbackFeed))
	mux.HandleFunc("GET /admin/v1/tarpit", ro(a.tarpit))
	mux.HandleFunc("GET /admin/v1/decoys", ro(a.decoys))
	mux.HandleFunc("GET /admin/v1/rollout", ro(a.rollout))
	mux.HandleFunc("POST /admin/v1/rollout/resume", rw("rollout.resume", a.resume))
	mux.HandleFunc("GET /admin/v1/top", ro(a.top))
	mux.HandleFunc("GET /admin/v1/allowlist", ro(a.allowList))
	mux.HandleFunc("GET /admin/v1/allowlist/check/{ip}", ro(a.allowCheck))
	mux.HandleFunc("GET /admin/v1/events/stream", ro(a.events))
	if a.o.UI {
		registerUI(mux, a)
	}
}

// auth admits socket requests, and TCP requests with the bearer token
// (or, for GET requests only, the dashboard cookie derived from it).
func (a *API) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if onSocket(r) {
			next(w, r)
			return
		}
		ok, limited := a.admitted(r)
		if !ok {
			refuse(w, limited)
			return
		}
		next(w, r)
	}
}

// authAudited is auth for mutating routes: a refused attempt is also
// written to the audit log (at most one record a second, so an
// unauthenticated caller cannot fill the disk).
func (a *API) authAudited(op string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ok, limited := onSocket(r), false
		if !ok && hasBearer(r) {
			ok, limited = a.admitted(r)
		}
		if ok {
			next(w, r)
			return
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		// One record a second per client address, and at most 20 a second
		// in total, so attribution survives a noisy client.
		if a.deniedTotal.Allow(host) {
			_ = a.o.Audit.Write(AuditRecord{Time: a.o.Now().UTC(), Caller: "unauthenticated from " + r.RemoteAddr, Op: op,
				Result: "refused: admin token required"})
		}
		refuse(w, limited)
	}
}

// admitted checks the token or dashboard cookie of a TCP request. limited
// reports that the address has sent too many wrong tokens, in which case
// this one was not even looked at: answering it would tell a guesser
// whether it was right.
func (a *API) admitted(r *http.Request) (ok, limited bool) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if hasBearer(r) && a.bearerFails.blocked(host) {
		return false, true
	}
	ok = a.uiAuthorised(r)
	if !ok && hasBearer(r) {
		a.bearerFails.fail(host)
	}
	return ok, false
}

func refuse(w http.ResponseWriter, limited bool) {
	if limited {
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusTooManyRequests, "too many wrong admin tokens; wait a second")
		return
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="bindii-admin"`)
	writeErr(w, http.StatusUnauthorized, "admin token required")
}

func hasBearer(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// mutating runs a state-changing handler with fail-closed auditing: an
// "attempt" record (caller, time, operation) is appended and synced first,
// and if it cannot be written the call is refused before anything
// changes. A second record with the change and its outcome (including
// refused calls) follows.
func (a *API) mutating(op string, h func(http.ResponseWriter, *http.Request) (map[string]any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		who := caller(r)
		id := a.seq.Add(1)
		if err := a.o.Audit.Write(AuditRecord{ID: id, Time: a.o.Now().UTC(), Caller: who, Op: op, Result: "attempt"}); err != nil {
			a.log.Error("admin audit log unavailable; refusing the change", "op", op, "error", err.Error())
			writeErr(w, http.StatusServiceUnavailable, "the audit log cannot be written; no change was made")
			return
		}
		change, err := h(w, r)
		rec := AuditRecord{ID: id, Time: a.o.Now().UTC(), Caller: who, Op: op, Change: change, Result: "ok"}
		if err != nil {
			rec.Result = err.Error()
		}
		if aerr := a.o.Audit.Write(rec); aerr != nil {
			a.log.Error("writing the admin audit log failed after the change", "op", op, "error", aerr.Error())
		}
		a.log.Info("admin change", "op", op, "caller", rec.Caller, "result", rec.Result)
	}
}

// httpError carries a status for handler errors.
type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func fail(w http.ResponseWriter, status int, msg string) error {
	writeErr(w, status, msg)
	return &httpError{status, msg}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (a *API) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.o.Backend.Status(r.Context()))
}

// parseDecisionFilter reads scope, origin, action, include_expired and
// limit query parameters.
func parseDecisionFilter(r *http.Request) (decision.Filter, string, bool, error) {
	q := r.URL.Query()
	f := decision.Filter{IncludeShadow: true, Limit: 100}
	for _, s := range splitList(q["scope"]) {
		if !validScope(decision.Scope(s)) {
			return f, "", false, fmt.Errorf("unknown scope %q", s)
		}
		f.Scopes = append(f.Scopes, decision.Scope(s))
	}
	f.Origins = splitList(q["origin"])
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 100000 {
			return f, "", false, errors.New("limit must be between 1 and 100000")
		}
		f.Limit = n
	}
	inc := q.Get("include_expired") == "true"
	return f, q.Get("action"), inc, nil
}

func validScope(s decision.Scope) bool {
	return slices.Contains(decision.AllScopes, s)
}

func splitList(vs []string) []string {
	var out []string
	for _, v := range vs {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// DecisionList is the decisions response.
type DecisionList struct {
	Decisions []decision.Decision `json:"decisions"`
	// More reports that the limit has left some out.
	More bool `json:"more,omitempty"`
	// Passed are the IDs of those that challenge someone who has passed.
	Passed  []int64            `json:"passed,omitempty"`
	Expired []decision.Removed `json:"recently_removed,omitempty"`
}

func (a *API) listDecisions(w http.ResponseWriter, r *http.Request) {
	f, action, inc, err := parseDecisionFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	limit := f.Limit
	f.Limit = 0
	var keep func(decision.Decision) bool
	if action != "" {
		keep = func(d decision.Decision) bool { return d.Action == action }
	}
	out := DecisionList{Decisions: a.o.Backend.Decisions().Find(f, keep, limit+1)}
	if len(out.Decisions) > limit {
		out.Decisions, out.More = out.Decisions[:limit], true
	}
	for _, d := range out.Decisions {
		if d.Action == decision.ActionChallenge && a.o.Backend.Passed(d) {
			out.Passed = append(out.Passed, d.ID)
		}
	}
	if inc {
		for _, d := range a.o.Backend.Decisions().RecentlyRemoved(f, 0) {
			if action != "" && d.Action != action {
				continue
			}
			if len(out.Expired) >= limit {
				break
			}
			out.Expired = append(out.Expired, d)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// AddDecision is the body of POST /admin/v1/decisions.
type AddDecision struct {
	Scope           decision.Scope `json:"scope"`
	Value           string         `json:"value"`
	Action          string         `json:"action"`
	Duration        string         `json:"duration"`
	Reason          string         `json:"reason"`
	EnforceInShadow bool           `json:"enforce_in_shadow"`
}

// AddedDecision is the answer to AddDecision.
type AddedDecision struct {
	decision.Decision
	// Warning says why the decision is lost if Bindii stops, if it is.
	Warning string `json:"warning,omitempty"`
}

func (a *API) addDecision(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	var req AddDecision
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, fail(w, http.StatusBadRequest, "invalid JSON body")
	}
	change := map[string]any{"scope": req.Scope, "value": req.Value, "action": req.Action, "duration": req.Duration,
		"reason": req.Reason, "enforce_in_shadow": req.EnforceInShadow}
	dur, err := time.ParseDuration(req.Duration)
	if err != nil || dur <= 0 {
		return change, fail(w, http.StatusBadRequest, "duration must be a positive duration such as 4h")
	}
	now := a.o.Now()
	d, err := a.o.Backend.Decisions().Add(r.Context(), decision.Decision{Scope: req.Scope, Value: req.Value, Action: req.Action,
		Reason: req.Reason, Scenario: "manual", Origin: decision.OriginManual, EnforceInShadow: req.EnforceInShadow,
		CreatedAt: now, ExpiresAt: now.Add(dur)})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, decision.ErrFull) {
			status = http.StatusInsufficientStorage
		}
		return change, fail(w, status, err.Error())
	}
	change["id"] = d.ID
	added := AddedDecision{Decision: d}
	if why, bad := strings.CutPrefix(a.o.Backend.Status(r.Context()).Health["decisions"], "degraded: "); bad {
		added.Warning = why
	}
	writeJSON(w, http.StatusCreated, added)
	return change, nil
}

func (a *API) deleteDecision(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return nil, fail(w, http.StatusBadRequest, "invalid id")
	}
	change := map[string]any{"id": id}
	d, err := a.o.Backend.Decisions().Delete(r.Context(), id)
	if errors.Is(err, decision.ErrNotFound) {
		return change, fail(w, http.StatusNotFound, "decision not found")
	}
	if err != nil {
		return change, fail(w, http.StatusInternalServerError, err.Error())
	}
	change["scope"], change["value"], change["action"], change["origin"] = d.Scope, d.Value, d.Action, d.Origin
	writeJSON(w, http.StatusOK, map[string]any{"deleted": []decision.Decision{d}})
	return change, nil
}

// deleteDecisionsByValue deletes every decision with a scope and value
// (DELETE /admin/v1/decisions?scope=ip&value=203.0.113.7).
func (a *API) deleteDecisionsByValue(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	scope, value := decision.Scope(r.URL.Query().Get("scope")), r.URL.Query().Get("value")
	change := map[string]any{"scope": scope, "value": value}
	now := a.o.Now()
	probe := decision.Decision{Scope: scope, Value: value, Action: "log", Origin: decision.OriginManual, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := decision.Normalise(&probe); err != nil {
		return change, fail(w, http.StatusBadRequest, err.Error())
	}
	all := a.o.Backend.Decisions().Find(decision.Filter{IncludeShadow: true, Scopes: []decision.Scope{probe.Scope}},
		func(d decision.Decision) bool { return d.Value == probe.Value }, 0)
	var deleted []decision.Decision
	var failed []int64
	for _, d := range all {
		x, err := a.o.Backend.Decisions().Delete(r.Context(), d.ID)
		switch {
		case err == nil:
			deleted = append(deleted, x)
		case !errors.Is(err, decision.ErrNotFound): // already gone is fine
			failed = append(failed, d.ID)
		}
	}
	if len(failed) > 0 {
		change["failed_ids"] = failed
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "some decisions could not be deleted", "deleted": deleted, "failed_ids": failed})
		return change, fmt.Errorf("%d decision(s) could not be deleted", len(failed))
	}
	ids := make([]int64, 0, len(deleted))
	for _, d := range deleted {
		ids = append(ids, d.ID)
	}
	change["ids"] = ids
	if len(deleted) == 0 {
		return change, fail(w, http.StatusNotFound, "no decision for that scope and value")
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
	return change, nil
}

func (a *API) inspect(w http.ResponseWriter, r *http.Request) {
	in, err := a.o.Backend.Inspect(r.PathValue("key"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, in)
}

func (a *API) scenarios(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.o.Backend.Scenarios())
}

func (a *API) reloadScenarios(w http.ResponseWriter, _ *http.Request) (map[string]any, error) {
	rep, err := a.o.Backend.ReloadScenarios()
	if err != nil {
		return nil, fail(w, http.StatusConflict, err.Error())
	}
	writeJSON(w, http.StatusOK, rep)
	return map[string]any{"loaded": len(rep.Scenarios), "errors": len(rep.Errors)}, nil
}

func (a *API) feeds(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"feeds": a.o.Backend.Feeds()})
}

func (a *API) updateFeeds(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	source := r.URL.Query().Get("source")
	change := map[string]any{"source": source}
	// A feed update may take minutes: allow for that even if the server
	// is given a write timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(6 * time.Minute))
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	st, err := a.o.Backend.UpdateFeeds(ctx, source)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "feeds": st})
		return change, err
	}
	writeJSON(w, http.StatusOK, map[string]any{"feeds": st})
	return change, nil
}

func (a *API) rollbackFeed(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	source, reason := r.URL.Query().Get("source"), r.URL.Query().Get("reason")
	if reason == "" {
		reason = "operator rollback"
	}
	change := map[string]any{"source": source, "reason": reason}
	if source == "" {
		return change, fail(w, http.StatusBadRequest, "source is required")
	}
	prev, err := a.o.Backend.RollbackFeed(source, reason)
	if err != nil {
		return change, fail(w, http.StatusConflict, err.Error())
	}
	change["now"] = prev
	writeJSON(w, http.StatusOK, map[string]any{"source": source, "version": prev})
	return change, nil
}

func (a *API) tarpit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.o.Backend.Tarpit())
}

func (a *API) decoys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.o.Backend.Decoys())
}

func (a *API) rollout(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.o.Backend.Rollout())
}

func (a *API) resume(w http.ResponseWriter, _ *http.Request) (map[string]any, error) {
	was := a.o.Backend.ResumeRollout()
	writeJSON(w, http.StatusOK, map[string]any{"resumed": was, "rollout": a.o.Backend.Rollout()})
	return map[string]any{"was_tripped": was}, nil
}

func (a *API) top(w http.ResponseWriter, r *http.Request) {
	since := 24 * time.Hour
	if s := r.URL.Query().Get("since"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			writeErr(w, http.StatusBadRequest, "since must be a positive duration")
			return
		}
		since = d
	}
	writeJSON(w, http.StatusOK, a.o.Backend.Top(since))
}

func (a *API) allowList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.o.Backend.AllowList())
}

func (a *API) allowCheck(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if _, err := netip.ParseAddr(ip); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid IP address")
		return
	}
	res, err := a.o.Backend.AllowCheck(ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// events streams recent decisions and detections as server-sent events.
func (a *API) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	if a.streams.Add(1) > int64(a.o.MaxStreams) {
		a.streams.Add(-1)
		writeErr(w, http.StatusServiceUnavailable, "too many streams")
		return
	}
	defer a.streams.Add(-1)
	// A stream sets its own write deadline before each write, so it lives
	// as long as the client keeps reading whatever write timeout the
	// server has (none today), and a client that stops reading is cut off.
	rc := http.NewResponseController(w)
	extend := func() { _ = rc.SetWriteDeadline(time.Now().Add(a.o.Keepalive + 30*time.Second)) }
	extend()
	// Browsers send Last-Event-ID when they reconnect; the backend replays
	// only what the client missed.
	after, _ := strconv.ParseUint(r.Header.Get("Last-Event-ID"), 10, 64)
	if after == 0 {
		after, _ = strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	}
	ch, unsub := a.o.Backend.Subscribe(after)
	defer unsub()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": bindii admin events\n\n")
	fl.Flush()
	ka := time.NewTicker(a.o.Keepalive)
	defer ka.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-a.done:
			return
		case <-ka.C:
			extend()
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			fl.Flush()
		case ev, ok := <-ch:
			if !ok {
				return
			}
			extend()
			b, _ := json.Marshal(ev) // JSON escapes control characters: no event injection
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, sseName(ev.Kind), b); err != nil {
				return
			}
			fl.Flush()
		}
	}
}

func sseName(kind string) string {
	switch kind {
	case "detection", "decision", "decoy", "removed":
		return kind
	}
	return "event"
}

// rateLimit allows one event per client and at most per events in total
// in each one-second interval, and at most daily a day. Its memory is
// bounded by per.
type rateLimit struct {
	mu      sync.Mutex
	per     int
	daily   int
	now     func() time.Time
	sec     int64
	clients map[string]bool
	day     int64
	today   int
}

func (l *rateLimit) Allow(client string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	if d := t.Unix() / 86400; d != l.day {
		l.day, l.today = d, 0
	}
	if s := t.Unix(); s != l.sec || l.clients == nil {
		l.sec, l.clients = s, map[string]bool{}
	}
	if l.clients[client] || len(l.clients) >= l.per || (l.daily > 0 && l.today >= l.daily) {
		return false
	}
	l.clients[client] = true
	l.today++
	return true
}

// failLimit blocks an address for a second after each failed sign-in, once
// it has had free failures within a minute, so a short hand-written token
// cannot be guessed quickly. It remembers at most failLimitMax addresses.
//
// An IPv6 host has a /64 of addresses to guess from, so these are limited
// together as well, but only after many more failures: an office or a cluster
// may share a /64, and one wrong script must not lock everybody out.
type failLimit struct {
	free int

	mu    sync.Mutex
	now   func() time.Time
	hosts map[string]failState
}

type failState struct {
	n     int // failures since
	since time.Time
	until time.Time // blocked until
}

const (
	failLimitMax    = 4096
	failLimitWindow = time.Minute
)

// netFailures is how many failures within a minute a /64 may have that is
// used by addresses which have free ones each.
func netFailures(free int) int { return 80 + 10*free }

// limitKeys returns what the failures of an address count for: the address,
// and the /64 of an IPv6 one, or "".
func limitKeys(host string) (addr, network string) {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return host, ""
	}
	if a = a.Unmap(); a.Is6() && !a.IsLinkLocalUnicast() {
		p, _ := a.Prefix(64)
		network = p.String()
	}
	return a.String(), network
}

func newFailLimit(now func() time.Time, free int) *failLimit {
	return &failLimit{free: free, now: now, hosts: map[string]failState{}}
}

func (l *failLimit) blocked(host string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	addr, network := limitKeys(host)
	return now.Before(l.hosts[addr].until) || now.Before(l.hosts[network].until) || now.Before(l.hosts[""].until)
}

func (l *failLimit) fail(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.hosts) >= failLimitMax {
		for k, s := range l.hosts {
			if !now.Before(s.until) {
				delete(l.hosts, k)
			}
		}
		if len(l.hosts) >= failLimitMax {
			// Every remembered address is still blocked: block everyone
			// briefly rather than grow without bound.
			l.hosts = map[string]failState{"": {until: now.Add(time.Second)}}
		}
	}
	count := func(key string, free int) {
		s := l.hosts[key]
		if now.Sub(s.since) > failLimitWindow {
			s = failState{since: now}
		}
		s.n++
		if s.n > free {
			s.until = now.Add(time.Second)
		}
		l.hosts[key] = s
	}
	addr, network := limitKeys(host)
	count(addr, l.free)
	if network != "" {
		count(network, netFailures(l.free))
	}
}
