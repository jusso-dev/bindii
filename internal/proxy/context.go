package proxy

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// ActionKind is the outcome an inspection stage asks for.
type ActionKind int

// Action kinds, ordered by severity.
const (
	ActionAllow ActionKind = iota
	ActionLog
	ActionChallenge
	ActionTarpit
	ActionBlock
	// ActionDecoy serves decoy content. It ranks highest so a decoy hit is
	// always answered with the decoy, and it is served in shadow mode too:
	// serving fake content blocks no one.
	ActionDecoy
)

var actionNames = [...]string{"allow", "log", "challenge", "tarpit", "block", "decoy"}

// String implements fmt.Stringer.
func (k ActionKind) String() string {
	if k < 0 || int(k) >= len(actionNames) {
		return "unknown"
	}
	return actionNames[k]
}

// ParseActionKind maps a name to an ActionKind.
func ParseActionKind(s string) (ActionKind, bool) {
	for i, n := range actionNames {
		if n == s {
			return ActionKind(i), true
		}
	}
	return ActionAllow, false
}

// Enforcing reports whether the action changes the response for the client.
func (k ActionKind) Enforcing() bool { return k >= ActionChallenge && k != ActionDecoy }

// Action is a decision about the current request.
type Action struct {
	Kind     ActionKind
	Status   int
	Reason   string
	Scenario string
	Duration time.Duration
	Shadow   bool // decision recorded but not enforced
	// EnforceInShadow marks explicit manual decisions that are enforced in
	// shadow mode, during forced shadow and for allowlisted clients.
	EnforceInShadow bool
	// Manual marks operator decisions: they apply to every client (no
	// canary selection) and stay active during forced shadow.
	Manual bool
	// Staged marks decisions from feed content in its staging period.
	Staged     bool
	decisionID int64 // the stored decision this came from, if any
}

// ResponseMeta describes the response sent to the client.
type ResponseMeta struct {
	// Status is 0 when there was none: the client went away before the
	// application answered.
	Status   int
	Bytes    int64
	Duration time.Duration
	// answered is how long it took until the response began. The client has
	// learned what there was to learn then, and takes the rest when it likes.
	answered time.Duration
	Type     string // the Content-Type field
	Location string // the field of that name, where a redirect leads
	// Broken reports an error for which the request is not to blame (see
	// brokenRequests).
	Broken bool
	// Worked tells, of a server error, how often exactly the same request worked
	// before: 0, 1 or more often.
	Worked int
	// Had reports that the application has served the same page to the same
	// address before (see gonePages).
	Had bool
	// Known reports that the application has this endpoint (see
	// knownEndpoints).
	Known bool
}

// RequestContext carries per-request state through the pipeline. It is
// pooled; stages and observers must not retain it after they return.
type RequestContext struct {
	RequestID   string
	ReceivedAt  time.Time
	Client      identity.Client
	Request     *http.Request
	Response    *ResponseMeta
	Annotations map[string]any

	// Intended is the strongest action any stage asked for, or, when that
	// was waived, the strongest one that was not (Waived is then the
	// former). Applied is what was actually done after shadow and fail-mode
	// handling.
	Intended Action
	Waived   Action
	Applied  Action
	// The strongest action is not always enforced. When it is waived, the
	// gate falls back to these, which are waived under fewer and fewer
	// conditions: live is the strongest action other than a stored shadow
	// decision, operator the strongest manual one, and always the strongest
	// one marked enforce_in_shadow.
	live, operator, always Action

	// writer is where the response goes, while it is being served.
	writer http.ResponseWriter
	// body is the request's body, once it has been inspected, and timed what
	// it is read from, if that has a limit.
	body  *bodySource
	timed *timedBody
	// Route is the matched route template ("host/prefix" from the
	// configuration), set when the request reaches the router.
	Route string
	// Rollout is the rollout gate outcome for gated actions: enforced,
	// shadow, forced_shadow, canary_excluded, allowlisted or gate_error.
	Rollout string

	// FromApp reports that the application answered, not Bindii.
	FromApp bool
	// abandoned reports that the client went away before the upstream
	// answered, so nobody saw a response.
	abandoned bool

	// Inspection outcome flags.
	BudgetExceeded bool
	BreakerOpen    bool
	InspectErr     error

	resp        ResponseMeta
	holder      *rcHolder
	maxBody     int64
	bodyPrefix  []byte
	bodyRead    bool
	bodyErr     error
	signed      bool      // see stream.signed
	late        *keptBody // a body that the stages could not see
	annotations map[string]any
}

var rcPool = sync.Pool{New: func() any {
	return &RequestContext{annotations: make(map[string]any, 4)}
}}

func acquireContext() *RequestContext {
	rc := rcPool.Get().(*RequestContext)
	rc.Annotations = rc.annotations
	rc.Response = &rc.resp
	return rc
}

func releaseContext(rc *RequestContext) {
	if rc.holder != nil {
		// Anything that kept r.Context() (for example a goroutine started by
		// an embedded app) now sees no RequestContext instead of a recycled
		// one.
		rc.holder.rc.Store(nil)
	}
	ann := rc.annotations
	if len(ann) > 64 {
		ann = make(map[string]any, 4) // do not keep oversized maps in the pool
	} else {
		clear(ann)
	}
	*rc = RequestContext{annotations: ann}
	rcPool.Put(rc)
}

// InspectBody returns up to the configured inspection limit of the request
// body. The full body, including the inspected prefix, is replayed to the
// upstream unchanged. The prefix buffer is owned by the request (it is not
// pooled) because the upstream transport may still be reading the replayed
// body after the handler returns. The body is read at most once per request; later
// calls return the same prefix. A nil slice with a nil error means the
// request has no body.
func (rc *RequestContext) InspectBody() ([]byte, error) {
	if rc.bodyRead {
		return rc.bodyPrefix, rc.bodyErr
	}
	rc.bodyRead = true
	r := rc.Request
	if r == nil || r.Body == nil || r.Body == http.NoBody || rc.maxBody <= 0 {
		return nil, nil
	}
	limit := rc.maxBody
	if r.ContentLength >= 0 && r.ContentLength < limit {
		limit = r.ContentLength
	}
	prefix, err := readUpTo(r.Body, limit)
	if err != nil && !errors.Is(err, io.EOF) {
		rc.bodyErr = fmt.Errorf("%w: %w", ErrClientBody, err)
	}
	if rc.bodyErr != nil {
		// The client body failed mid-read. The request is answered with 400
		// and never forwarded, so the original body is left in place rather
		// than splicing a partial prefix onto it.
		rc.bodyPrefix = nil
		return nil, rc.bodyErr
	}
	rc.bodyPrefix = prefix
	rc.body = newBodySource(rc.bodyPrefix, r.Body)
	r.Body = rc.body.current
	return rc.bodyPrefix, rc.bodyErr
}

// readUpTo reads limit bytes, or up to the end. The buffer grows with what has
// arrived: a client may announce much and send nothing.
func readUpTo(r io.Reader, limit int64) ([]byte, error) {
	b := make([]byte, 0, min(limit, 4<<10))
	for int64(len(b)) < limit {
		if len(b) == cap(b) {
			b = append(make([]byte, 0, min(limit, 4*int64(cap(b)))), b...)
		}
		n, err := r.Read(b[len(b):cap(b)])
		b = b[:len(b)+n]
		if err != nil {
			return b, err
		}
	}
	return b, nil
}

// ErrClientBody marks failures reading the client's request body. They
// are client faults, not internal inspection errors: the request is answered
// with 400 and the circuit breaker is not affected.
var ErrClientBody = errors.New("reading client request body")

// rcHolder lets the context value be cleared when the RequestContext is
// recycled.
type rcHolder struct {
	rc atomic.Pointer[RequestContext]
}
