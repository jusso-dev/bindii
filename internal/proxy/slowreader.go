package proxy

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// slowReaders ends what is sent to clients that do not read it. Nothing else
// would: a connection whose client says "not now" lasts for ever, and with it
// the one to the application and what is under way in between. Over HTTP/2, one
// connection can hold hundreds of responses.
//
// People do stop reading: somebody pauses a video, or a program works on what it
// has got so far. So a client may keep a few responses waiting for longer than
// is usual, but not many, and nobody may once there are too many in all.
type slowReaders struct {
	// often is how often to look. A write that has waited for so long counts.
	often time.Duration
	// few is how many of a client may wait for long, and the rest for short, as
	// all do when there are more than many.
	few, many   int
	long, short time.Duration

	mu    sync.Mutex
	of    map[string]int // how many wait, by client
	total int
	ended atomic.Uint64
}

func newSlowReaders() *slowReaders {
	return &slowReaders{often: 15 * time.Second, few: 20, many: 1000, long: 10 * time.Minute, short: time.Minute}
}

// tooLong counts a write of a client that waits, if it is seen for the first
// time, and reports whether it has waited for too long. Then it does not count
// any more, so that of many at the same moment only as many end as have to.
func (s *slowReaders) tooLong(client string, first bool, waited time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if first {
		if s.of == nil {
			s.of = map[string]int{}
		}
		s.of[client]++
		s.total++
	}
	limit := s.long
	if s.of[client] > s.few || s.total > s.many {
		limit = s.short
	}
	if waited < limit {
		return false
	}
	s.ended.Add(1)
	s.forget(client)
	return true
}

// over is called when a write that counts has got on, or has ended.
func (s *slowReaders) over(client string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forget(client)
}

func (s *slowReaders) forget(client string) {
	s.total--
	if s.of[client]--; s.of[client] <= 0 {
		delete(s.of, client)
	}
}

// count returns how many writes have waited for some time.
func (s *slowReaders) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total
}

// pendingWrite watches the writes of one connection or response, of which there
// is one at a time.
type pendingWrite struct {
	s      *slowReaders
	client string
	cut    func() // has the write fail, and those after it

	since atomic.Int64 // when the one under way began, or 0
	armed atomic.Bool  // the timer runs

	mu      sync.Mutex
	timer   *time.Timer
	counted bool
	done    bool
}

func (p *pendingWrite) begin() {
	p.since.Store(time.Now().UnixNano())
	if !p.armed.Load() {
		p.arm()
	}
}

func (p *pendingWrite) end() { p.since.Store(0) }

func (p *pendingWrite) arm() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done || p.armed.Swap(true) {
		return
	}
	if p.timer == nil {
		p.timer = time.AfterFunc(p.s.often, p.look)
	} else {
		p.timer.Reset(p.s.often)
	}
}

// look sees whether the write that is under way has waited for too long.
func (p *pendingWrite) look() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done {
		return
	}
	since := p.since.Load()
	waited := time.Duration(time.Now().UnixNano() - since)
	if since == 0 || waited < p.s.often {
		p.uncount()
		if since == 0 {
			p.armed.Store(false)
			if p.since.Load() == 0 {
				return
			}
			p.armed.Store(true) // one has begun just now, and saw the timer running
		}
		p.timer.Reset(p.s.often)
		return
	}
	if p.s.tooLong(p.client, !p.counted, waited) {
		p.counted = false
		p.cut()
		p.finish()
		return
	}
	p.counted = true
	p.timer.Reset(p.s.often)
}

func (p *pendingWrite) uncount() {
	if p.counted {
		p.counted = false
		p.s.over(p.client)
	}
}

func (p *pendingWrite) finish() {
	p.done = true
	p.uncount()
	if p.timer != nil {
		p.timer.Stop()
	}
}

// stop ends the watch. When it returns, cut is not called any more.
func (p *pendingWrite) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.done {
		p.finish()
	}
}

// listener returns ln with a watch on what its connections write.
func (s *slowReaders) listener(ln net.Listener) net.Listener { return slowReaderListener{ln, s} }

type slowReaderListener struct {
	net.Listener
	s *slowReaders
}

func (l slowReaderListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	w := &watchedConn{Conn: c}
	client := c.RemoteAddr().String()
	if ap, err := netip.ParseAddrPort(client); err == nil {
		client = identity.HostName(ap.Addr())
	}
	w.p = pendingWrite{s: l.s, client: client, cut: func() {
		// Without this the system would go on for minutes to offer the client
		// what has not been sent.
		if t, ok := c.(*net.TCPConn); ok {
			_ = t.SetLinger(0)
		}
		_ = c.Close()
	}}
	return w, nil
}

// response returns the watch on a response over HTTP/2, where a client can
// refuse one and read others. In HTTP/1 the connection has one.
func (s *slowReaders) response(rw *respWriter, client identity.Client) *pendingWrite {
	return &pendingWrite{s: s, client: identity.HostName(client.IP), cut: func() {
		rw.cut.Store(true)
		cutOff(rw.w)
	}}
}

// last is called when the handler of a response is about to return. The server
// sends the rest of it then, a few kilobytes that nobody watches.
func (p *pendingWrite) last(rw *respWriter) {
	p.stop()
	if rw.bytes > 0 && !rw.cut.Load() {
		_ = http.NewResponseController(rw.w).SetWriteDeadline(time.Now().Add(p.s.short))
	}
}

type watchedConn struct {
	net.Conn
	p pendingWrite
}

func (c *watchedConn) Write(b []byte) (int, error) {
	c.p.begin()
	defer c.p.end()
	return c.Conn.Write(b)
}

func (c *watchedConn) Close() error {
	c.p.stop()
	return c.Conn.Close()
}
