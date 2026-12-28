package decision

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/logging"
	"github.com/jusso-dev/bindii/internal/stopwrite"
)

// APIOptions configure the Decision API.
type APIOptions struct {
	Store     *Store
	Keys      *Keys
	DB        *DB
	Keepalive time.Duration
	// MaxStreams bounds concurrent SSE streams.
	MaxStreams int
	Log        *slog.Logger
	Now        func() time.Time
}

// API serves the local Decision API.
type API struct {
	o       APIOptions
	log     *slog.Logger
	limiter *authLimiter
	tokens  *tokenSigner
	streams atomic.Int64
	elim    *logging.ErrorLimiter
	// running ends on Shutdown.
	running context.Context
	stop    context.CancelFunc
	maxAge  time.Duration // of a stream
}

// maxStreamAge is when a stream ends, and the client has to ask again. The kernel
// takes keepalives for a process that hangs for days, so an open stream alone
// does not show for ever that somebody is there. Bindii's own bouncers ask again
// every ten minutes anyway.
const maxStreamAge = 30 * time.Minute

// NewAPI returns the API handler set.
func NewAPI(o APIOptions) *API {
	if o.Keepalive <= 0 {
		o.Keepalive = 15 * time.Second
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = 200
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	running, stop := context.WithCancel(context.Background())
	return &API{o: o, running: running, stop: stop, maxAge: maxStreamAge, log: o.Log.With("component", "decision-api"), limiter: newAuthLimiter(o.Now),
		tokens: newTokenSigner(), elim: logging.NewErrorLimiter(10 * time.Second)}
}

// Shutdown ends every stream, so that the HTTP server can stop. Clients
// reconnect and resume from their cursor.
func (a *API) Shutdown() { a.stop() }

// Register adds the API routes to mux.
func (a *API) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/auth/token", a.token)
	mux.HandleFunc("GET /v1/decisions", a.auth(PermRead, a.list))
	mux.HandleFunc("GET /v1/decisions/stream", a.auth(PermRead, a.stream))
	mux.HandleFunc("POST /v1/decisions", a.auth(PermWrite, a.add))
	mux.HandleFunc("DELETE /v1/decisions/{id}", a.auth(PermWrite, a.del))
	mux.HandleFunc("GET /v1/heartbeat", a.auth(PermRead, a.heartbeat))
}

type ctxKey struct{}

func actor(r *http.Request) Bouncer {
	b, _ := r.Context().Value(ctxKey{}).(Bouncer)
	return b
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// auth checks the bearer key (or a short-lived token) and permission.
// Failures are counted per client address; after repeated failures the
// address is locked out, but only for unauthenticated attempts: a valid
// key still works, so one bouncer with a stale key cannot lock every
// local bouncer out of a loopback-only API. Keys are 256-bit random, so
// the lockout limits log noise and load rather than guessing.
func (a *API) auth(perm string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.o.Keys == nil {
			// Not a 401: the keys may be fine, and a bouncer must keep what
			// it has rather than take its key for revoked.
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusServiceUnavailable, "bouncer keys are unavailable: the decision database could not be opened")
			return
		}
		ip := clientIP(r)
		cred, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || cred == "" {
			if a.reject(w, ip) {
				return
			}
			a.limiter.fail(ip)
			w.Header().Set("WWW-Authenticate", `Bearer realm="bindii"`)
			writeErr(w, http.StatusUnauthorized, "missing bearer credentials")
			return
		}
		b, ok := a.o.Keys.Authenticate(cred)
		if !ok {
			b, ok = a.tokens.verify(cred, a.o.Now())
			if ok {
				// The key a token came from must still exist, and its
				// current permission applies.
				var cur Bouncer
				cur, ok = a.o.Keys.byName(b.Name)
				ok = ok && cur.CreatedAt.Equal(b.CreatedAt)
				b = cur
			}
		}
		if !ok {
			if a.reject(w, ip) {
				return
			}
			if a.limiter.fail(ip) && a.elim.Allow("lockout:"+ip) {
				a.log.Warn("decision API client locked out after repeated authentication failures", "remote", ip)
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="bindii", error="invalid_token"`)
			writeErr(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		if perm == PermWrite && b.Perm != PermWrite {
			writeErr(w, http.StatusForbidden, "this key may only read decisions")
			return
		}
		a.o.Keys.Seen(b.Name, ip)
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, b)))
	}
}

// reject answers 429 when ip is locked out.
func (a *API) reject(w http.ResponseWriter, ip string) bool {
	wait := a.limiter.locked(ip)
	if wait <= 0 {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	writeErr(w, http.StatusTooManyRequests, "too many failed authentication attempts")
	return true
}

// token exchanges a bouncer key for a short-lived token (15 minutes). A
// token cannot be exchanged for another, or a leaked one would never end.
func (a *API) token(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+tokenPrefix) {
		writeErr(w, http.StatusForbidden, "a token cannot be exchanged: use the bouncer key")
		return
	}
	a.auth(PermRead, func(w http.ResponseWriter, r *http.Request) {
		b := actor(r)
		exp := a.o.Now().Add(15 * time.Minute)
		writeJSON(w, http.StatusOK, map[string]any{"token": a.tokens.sign(b, exp), "expires_at": exp.UTC()})
	})(w, r)
}

func parseFilter(r *http.Request) (Filter, error) {
	q := r.URL.Query()
	var f Filter
	var err error
	if f.Scopes, err = ParseScopes(q.Get("scopes")); err != nil {
		return f, err
	}
	if o := q.Get("origins"); o != "" {
		for _, x := range strings.Split(o, ",") {
			f.Origins = append(f.Origins, strings.TrimSpace(x))
		}
	}
	f.IncludeShadow = q.Get("include_shadow") == "true"
	return f, nil
}

// list returns active decisions. With startup=true (or no since) it is a
// full snapshot with the cursor to stream from; with since=<cursor> it is
// the delta after that cursor.
func (a *API) list(w http.ResponseWriter, r *http.Request) {
	f, err := parseFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	q := r.URL.Query()
	if s := q.Get("since"); s != "" && q.Get("startup") != "true" {
		c, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "since must be a cursor")
			return
		}
		d, err := a.o.Store.Changes(c, f, 10000)
		if errors.Is(err, ErrCursorExpired) {
			writeJSON(w, http.StatusGone, map[string]any{"error": err.Error(), "resync": true})
			return
		}
		writeJSON(w, http.StatusOK, d)
		return
	}
	decs, cur := a.o.Store.Snapshot(f)
	writeJSON(w, http.StatusOK, Delta{Cursor: cur, New: decs})
}

// stream sends deltas as server-sent events. The event id is the cursor,
// so a client reconnecting with Last-Event-ID resumes where it left off.
func (a *API) stream(w http.ResponseWriter, r *http.Request) {
	if _, ok := w.(http.Flusher); !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	if a.streams.Add(1) > int64(a.o.MaxStreams) {
		a.streams.Add(-1)
		writeErr(w, http.StatusServiceUnavailable, "too many streams")
		return
	}
	defer a.streams.Add(-1)
	f, err := parseFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	since := a.o.Store.Cursor()
	sinceStr := r.Header.Get("Last-Event-ID")
	if sinceStr == "" {
		sinceStr = r.URL.Query().Get("since")
	}
	var snapshot []Decision
	if sinceStr != "" {
		if since, err = strconv.ParseInt(sinceStr, 10, 64); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid cursor")
			return
		}
	} else if r.URL.Query().Get("startup") == "true" {
		snapshot, since = a.o.Store.Snapshot(f)
	}
	ctx := r.Context()
	b := actor(r)
	ch, err := a.o.Store.Stream(ctx, since, f)
	if errors.Is(err, ErrCursorExpired) {
		writeJSON(w, http.StatusGone, map[string]any{"error": err.Error(), "resync": true})
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "stream failed")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	// A client that stops reading must not hold its stream for ever, nor
	// keep the check for a revoked key below from running. The deadline
	// covers one piece at a time, so a slow client can take a large
	// snapshot as long as it keeps reading.
	rcw := http.NewResponseController(w)
	defer func() { _ = rcw.SetWriteDeadline(time.Time{}) }()
	// On shutdown, a write that is waiting for the client gives up at once.
	defer stopwrite.When(a.running, rcw)()
	write := func(b []byte) error {
		for len(b) > 0 {
			n := min(len(b), 64<<10)
			_ = rcw.SetWriteDeadline(time.Now().Add(2 * a.o.Keepalive)) // unsupported in tests with a recorder
			if err := a.running.Err(); err != nil {
				return err // checked after setting the deadline, which may have undone Shutdown's
			}
			if _, err := w.Write(b[:n]); err != nil {
				return err
			}
			b = b[n:]
		}
		return rcw.Flush()
	}
	send := func(event string, d Delta) error {
		b, _ := json.Marshal(d)
		return write(fmt.Appendf(nil, "id: %d\nevent: %s\ndata: %s\n\n", d.Cursor, event, b))
	}
	if r.URL.Query().Get("startup") == "true" && sinceStr == "" {
		if err := send("snapshot", Delta{Cursor: since, New: snapshot}); err != nil {
			return
		}
	} else {
		// An empty first event tells the client its cursor without
		// implying anything about the decisions it holds.
		if err := send("cursor", Delta{Cursor: since}); err != nil {
			return
		}
	}
	ka := time.NewTicker(a.o.Keepalive)
	defer ka.Stop()
	old := time.NewTimer(a.maxAge)
	defer old.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-old.C:
			return
		case <-a.running.Done():
			return
		case d, ok := <-ch:
			if !ok {
				return
			}
			if d.Resync {
				_ = send("resync", d)
				return
			}
			if err := send("delta", d); err != nil {
				return
			}
		case <-ka.C:
			// A key revoked (or replaced) while streaming ends the stream.
			if cur, ok := a.o.Keys.byName(b.Name); !ok || !cur.CreatedAt.Equal(b.CreatedAt) {
				return
			}
			if err := write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			a.o.Keys.Seen(b.Name, clientIP(r)) // it may make no other request for long
		}
	}
}

// addRequest is the body of POST /v1/decisions.
type addRequest struct {
	Scope           Scope  `json:"scope"`
	Value           string `json:"value"`
	Action          string `json:"action"`
	Duration        string `json:"duration"`
	Reason          string `json:"reason"`
	Scenario        string `json:"scenario"`
	EnforceInShadow bool   `json:"enforce_in_shadow"`
}

func (a *API) add(w http.ResponseWriter, r *http.Request) {
	var req addRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	dur, err := time.ParseDuration(req.Duration)
	if err != nil || dur <= 0 {
		writeErr(w, http.StatusBadRequest, "duration must be a positive Go duration such as 4h")
		return
	}
	now := a.o.Now()
	d := Decision{Scope: req.Scope, Value: req.Value, Action: req.Action, Reason: req.Reason, Scenario: req.Scenario,
		Origin: OriginManual, EnforceInShadow: req.EnforceInShadow, CreatedAt: now, ExpiresAt: now.Add(dur)}
	if d.Scenario == "" {
		d.Scenario = "manual"
	}
	out, err := a.o.Store.Add(r.Context(), d)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrFull) {
			status = http.StatusInsufficientStorage
		}
		writeErr(w, status, err.Error())
		return
	}
	b := actor(r)
	detail, _ := json.Marshal(map[string]any{"id": out.ID, "scope": out.Scope, "value": out.Value, "action": out.Action,
		"expires_at": out.ExpiresAt.UTC(), "enforce_in_shadow": out.EnforceInShadow, "reason": out.Reason, "remote": clientIP(r)})
	a.audit(r.Context(), b.Name, "decision.add", string(detail))
	a.log.Info("manual decision added", "id", out.ID, "scope", out.Scope, "action", out.Action, "by", b.Name)
	writeJSON(w, http.StatusCreated, out)
}

func (a *API) del(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	d, err := a.o.Store.Delete(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, "decision not found")
		return
	}
	b := actor(r)
	detail, _ := json.Marshal(map[string]any{"id": d.ID, "scope": d.Scope, "value": d.Value, "action": d.Action, "origin": d.Origin, "remote": clientIP(r)})
	a.audit(r.Context(), b.Name, "decision.delete", string(detail))
	a.log.Info("decision deleted", "id", d.ID, "scope", d.Scope, "by", b.Name)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) heartbeat(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cursor": a.o.Store.Cursor(), "time": a.o.Now().UTC()})
}

func (a *API) audit(ctx context.Context, actor, op, detail string) {
	if a.o.DB == nil {
		return
	}
	// The change has been made: a client that disconnects now must not
	// keep it out of the log.
	if err := Audit(context.WithoutCancel(ctx), a.o.DB.SQL(), actor, op, detail); err != nil && a.elim.Allow("audit") {
		a.log.Error("writing the audit log failed", "error", err.Error())
	}
}

// authLimiter tracks authentication failures per client address: after
// 10 failures within 5 minutes the address is locked out for 5 minutes.
type authLimiter struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[string]*failures
}

type failures struct {
	n      int
	first  time.Time
	locked time.Time
}

const (
	maxAuthFailures = 10
	authWindow      = 5 * time.Minute
	lockout         = 5 * time.Minute
)

func newAuthLimiter(now func() time.Time) *authLimiter {
	return &authLimiter{now: now, m: map[string]*failures{}}
}

func (l *authLimiter) locked(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.m[ip]
	if !ok {
		return 0
	}
	if rem := f.locked.Sub(l.now()); rem > 0 {
		return rem
	}
	return 0
}

// fail records a failure and reports whether it caused a lockout.
func (l *authLimiter) fail(ip string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 10000 {
		for k, f := range l.m {
			if now.Sub(f.first) > authWindow && now.After(f.locked) {
				delete(l.m, k)
			}
		}
		if len(l.m) > 9000 {
			// A flood from many addresses. Forgetting the current lockouts
			// is acceptable for 256-bit keys; growing without limit is not.
			clear(l.m)
		}
	}
	f, ok := l.m[ip]
	if !ok || now.Sub(f.first) > authWindow {
		f = &failures{first: now}
		l.m[ip] = f
	}
	f.n++
	if f.n >= maxAuthFailures {
		f.locked = now.Add(lockout)
		f.n = 0
		f.first = now
		return true
	}
	return false
}

// tokenSigner issues short-lived HMAC tokens. The signing key is random
// per process, so tokens never survive a restart.
type tokenSigner struct{ key []byte }

func newTokenSigner() *tokenSigner {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return &tokenSigner{key: k}
}

const tokenPrefix = "bdt_"

func (t *tokenSigner) sign(b Bouncer, exp time.Time) string {
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], uint64(exp.Unix()))
	// The key's creation time binds the token to this key: a name deleted
	// and added again gets a new key, and old tokens stop working.
	payload := append(e[:], []byte(b.Perm+"|"+strconv.FormatInt(b.CreatedAt.UnixNano(), 10)+"|"+b.Name)...)
	m := hmac.New(sha256.New, t.key)
	m.Write(payload)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (t *tokenSigner) verify(tok string, now time.Time) (Bouncer, bool) {
	rest, ok := strings.CutPrefix(tok, tokenPrefix)
	if !ok || len(tok) > 512 {
		return Bouncer{}, false
	}
	p, s, ok := strings.Cut(rest, ".")
	if !ok {
		return Bouncer{}, false
	}
	payload, err1 := base64.RawURLEncoding.DecodeString(p)
	sig, err2 := base64.RawURLEncoding.DecodeString(s)
	if err1 != nil || err2 != nil || len(payload) < 9 {
		return Bouncer{}, false
	}
	m := hmac.New(sha256.New, t.key)
	m.Write(payload)
	if !hmac.Equal(sig, m.Sum(nil)) {
		return Bouncer{}, false
	}
	if now.Unix() >= int64(binary.BigEndian.Uint64(payload[:8])) {
		return Bouncer{}, false
	}
	parts := strings.SplitN(string(payload[8:]), "|", 3)
	if len(parts) != 3 {
		return Bouncer{}, false
	}
	created, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return Bouncer{}, false
	}
	return Bouncer{Perm: parts[0], CreatedAt: time.Unix(0, created), Name: parts[2]}, true
}
