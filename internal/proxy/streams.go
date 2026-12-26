package proxy

import (
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	// signed, if set, reports a request that an agent on the allowlist has signed.
	signed atomic.Pointer[func(*RequestContext) bool]
}

// stream is one of them.
type stream struct {
	rc     *RequestContext // with what it takes to decide again
	signed bool            // when it was opened: a signature is good for once, and not for long
	conn   net.Conn        // that the application has taken over, if it has

	mu    sync.Mutex
	ended bool
	end   func()
}

func (s *streams) add(rc *RequestContext, conn net.Conn, end func()) *stream {
	// The application may change the header while the stream is open. What counts
	// is what a session is known by.
	r := &http.Request{Method: rc.Request.Method, URL: &url.URL{Path: rc.Request.URL.Path}, Host: rc.Request.Host, Header: http.Header{}}
	for _, k := range []string{"Authorization", "Cookie"} {
		if v := rc.Request.Header[k]; v != nil {
			r.Header[k] = slices.Clone(v)
		}
	}
	st := &stream{rc: &RequestContext{Client: rc.Client, Request: r, ReceivedAt: rc.ReceivedAt}, conn: conn, end: end, signed: rc.signed}
	if f := s.signed.Load(); f != nil && !st.signed {
		st.signed = (*f)(rc)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = map[*stream]struct{}{}
	}
	s.open[st] = struct{}{}
	return st
}

// leave is called when the handler of a stream has returned. An application that
// has taken over the connection may go on with it.
func (s *streams) leave(st *stream) {
	if st.conn == nil {
		s.remove(st)
	} else if closed, known := isClosed(st.conn); closed || !known {
		s.remove(st)
	}
}

// isClosed reports whether a connection was closed on this side, if that is known.
func isClosed(c net.Conn) (closed, known bool) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return false, false
	}
	raw, err := sc.SyscallConn()
	return err != nil || raw.Control(func(uintptr) {}) != nil, true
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
	case "text/event-stream", "multipart/x-mixed-replace", "application/x-ndjson", "application/jsonl", "application/stream+json", "application/json-seq":
		return true
	default:
		return strings.HasPrefix(mt, "application/grpc") || strings.HasPrefix(mt, "application/connect+")
	}
}

// underTLS returns what a connection runs on. TLS would wait for the client to
// read what is under way, to say goodbye.
func underTLS(c net.Conn) net.Conn {
	if t, ok := c.(interface{ NetConn() net.Conn }); ok {
		return t.NetConn()
	}
	return c
}

// cutOff has the next write to a client fail, and gives up the request if there
// is nothing to write.
func cutOff(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Unix(1, 0))
	_ = rc.SetReadDeadline(time.Unix(1, 0))
}

// endStreams ends the open streams of clients that are held now.
func (d *DeceptionService) endStreams(now time.Time) {
	n, last := 0, DecisionRecord{}
	for _, st := range d.streams.all() {
		if rec, ok := d.holds(st, now); ok && st.stop() {
			n, last = n+1, rec
		}
		if st.conn != nil {
			if closed, _ := isClosed(st.conn); closed {
				d.streams.remove(st) // the handler may have returned long ago
			}
		}
	}
	if n > 0 {
		d.log.Info("open connections of held clients ended", "connections", n, "last_decision", last.ID, "action", last.Action.String(), "scenario", last.Scenario)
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
	c := st.rc.Client
	rec, ok := d.Decisions().Lookup(c, session, now, skip)
	if ok && !c.CommonKey && d.common != nil && (d.common(c.CorrelationKey) || d.common(c.OwnKey)) {
		c.CommonKey = true // since the stream was opened
		rec, ok = d.Decisions().Lookup(c, session, now, skip)
	}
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
	// As it is now. What is remembered of an address is for bouncers: others there
	// are held.
	allowed := func() bool {
		if _, ok := s.allow.Match(st.rc.Client, st.rc.Request.URL.Path); ok || st.signed {
			return true
		}
		v := g.bots.Load()
		if v == nil {
			return false
		}
		_, ok := v.Verified(st.rc.Client.IP, st.rc.Client.UserAgent)
		return ok
	}
	switch {
	case a.EnforceInShadow:
		return true
	case a.Shadow || s.mode == config.ModeShadow || allowed():
		return false
	case a.Manual:
		return true
	case s.mode == config.ModeCanary && !g.inCanary(st.rc, s):
		return false
	}
	return !g.Breaker.Tripped()
}

// signed reports a request that an agent on the allowlist has signed.
func (g *RolloutGate) signed(rc *RequestContext) bool {
	v := g.wba.Load()
	if v == nil || rc.Request == nil {
		return false
	}
	_, err := v.Verify(rc.Request, g.secure(rc))
	return err == nil
}
