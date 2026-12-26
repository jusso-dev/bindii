package proxy

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/scoring"
)

// streams are the WebSockets and event streams that are open. A request is
// decided on when it comes, and these last for hours: whoever is held meanwhile
// must not go on with them.
type streams struct {
	mu   sync.Mutex
	open map[*stream]struct{}
}

// stream is one of them.
type stream struct {
	rc *RequestContext // with what it takes to decide again

	allowOnce sync.Once
	allowed   bool // by the allowlist, when it was opened

	mu    sync.Mutex
	ended bool
	end   func()
}

func (s *streams) add(rc *RequestContext, end func()) *stream {
	st := &stream{rc: &RequestContext{Client: rc.Client, Request: rc.Request, ReceivedAt: rc.ReceivedAt}, end: end}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = map[*stream]struct{}{}
	}
	s.open[st] = struct{}{}
	return st
}

// remove forgets a stream. When it returns, stop does nothing any more.
func (s *streams) remove(st *stream) {
	s.mu.Lock()
	delete(s.open, st)
	s.mu.Unlock()
	st.mu.Lock()
	st.ended = true
	st.mu.Unlock()
}

func (s *streams) all() []*stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.open) == 0 {
		return nil
	}
	out := make([]*stream, 0, len(s.open))
	for st := range s.open {
		out = append(out, st)
	}
	return out
}

func (s *streams) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.open)
}

// stop ends the stream, and reports whether it was open. The connection may not
// be used once its handler has returned, which waits for this in remove.
func (st *stream) stop() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.ended {
		return false
	}
	st.ended = true
	st.end()
	return true
}

// isStream reports a content type of responses that go on until somebody ends
// them.
func isStream(contentType string) bool {
	switch mt := scoring.MediaType(contentType); mt {
	case "text/event-stream", "multipart/x-mixed-replace", "application/x-ndjson", "application/stream+json", "application/json-seq":
		return true
	default:
		return strings.HasPrefix(mt, "application/grpc")
	}
}

// hangUp closes a connection at once. TLS would wait for the client to read what
// is under way, to say goodbye.
func hangUp(c net.Conn) {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	_ = c.Close()
}

// cutOff has the next write to a client fail, so that the proxy gives up.
func cutOff(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Unix(1, 0))
}

// endStreams ends the open streams of clients that are held now.
func (d *DeceptionService) endStreams(now time.Time) {
	for _, st := range d.streams.all() {
		if rec, ok := d.holds(st, now); ok && st.stop() {
			d.log.Info("open connection ended", "decision", rec.ID, "action", rec.Action.String(), "scenario", rec.Scenario)
		}
	}
}

// holds returns the decision that a stream would not have been opened with. A
// challenge is none: the page that has the stream could not pass it.
func (d *DeceptionService) holds(st *stream, now time.Time) (DecisionRecord, bool) {
	session := ""
	if d.sessionKey != nil {
		session = d.sessionKey(st.rc)
	}
	skip := decision.Skip{Action: ActionChallenge.String()}
	if !d.enabled.Load() {
		skip.Origin = decision.OriginDecoy
	}
	rec, ok := d.Decisions().Lookup(st.rc.Client, session, now, skip)
	if !ok {
		return rec, false
	}
	for _, r := range []*DecisionRecord{&rec, rec.Always} {
		if r == nil || r.Action < ActionTarpit {
			continue
		}
		a := r.action()
		a.Shadow = r.Shadow
		if g := d.gate.Load(); g != nil && g.enforces(st, a) || g == nil && (r.EnforceInShadow || !d.shadow() && !r.Shadow) {
			return *r, true
		}
	}
	return rec, false
}

// enforces reports whether an action on the client of a stream is enforced, by
// the same rules as in Apply. Nothing is counted: it is no request.
func (g *RolloutGate) enforces(st *stream, a Action) bool {
	s := g.settings.Load()
	st.allowOnce.Do(func() { _, st.allowed = g.allowlisted(st.rc, s) }) // a signature is good for once
	switch {
	case a.EnforceInShadow:
		return true
	case st.allowed || g.exempts(st.rc.Client) || a.Shadow || s.mode == config.ModeShadow:
		return false
	case a.Manual:
		return true
	case s.mode == config.ModeCanary && !g.inCanary(st.rc, s):
		return false
	}
	return !g.Breaker.Tripped()
}
