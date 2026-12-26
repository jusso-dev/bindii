package proxy

import (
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

	mu sync.Mutex
	of map[string]int // how many wait, by client
	// total is how many wait in all. No client counts for more than few, or it
	// would take the long wait from everybody else.
	total int
	ended atomic.Uint64
}

func newSlowReaders() *slowReaders {
	return &slowReaders{often: 15 * time.Second, few: 20, many: 1000, long: 10 * time.Minute, short: time.Minute}
}

// tooLong counts a write of a client that waits, if it is seen for the first
// time, and reports whether it has waited for too long. Then it does not count
// any more, so that of many at the same moment only as many end as have to.
// A write that may be patient has the long time in any case.
func (s *slowReaders) tooLong(client string, first, patient bool, waited time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if first {
		if s.of == nil {
			s.of = map[string]int{}
		}
		if s.of[client]++; s.of[client] <= s.few {
			s.total++
		}
	}
	limit := s.long
	if !patient && (s.of[client] > s.few || s.total > s.many) {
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
	if s.of[client] <= s.few {
		s.total--
	}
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

var began = time.Now()

// ticks is the time since the program began, and never 0. Setting the clock
// does not change it.
func ticks() int64 { return int64(time.Since(began)) + 1 }

// pendingWrite watches the writes of one connection or response, of which there
// is one at a time.
type pendingWrite struct {
	s      *slowReaders
	client string
	cut    func() // has the write fail, and those after it
	// patient reports that it is not for the client that the write waits, or
	// not for one client.
	patient func() bool

	since atomic.Int64 // when the one under way began, in ticks, or 0
	armed atomic.Bool  // the timer runs

	mu      sync.Mutex
	timer   *time.Timer
	counted bool
	done    bool
}

func (p *pendingWrite) begin() {
	p.since.Store(ticks())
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
	waited := time.Duration(ticks() - since)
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
	if p.s.tooLong(p.client, !p.counted, p.patient(), waited) {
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

// response returns the watch on a response over HTTP/2, where a client can
// refuse one and read others. In HTTP/1 the connection has one.
//
// The responses on a connection share what the line to the client can carry. So
// long as something is being sent there, one that waits may just not have had its
// turn: it takes minutes to load a page with many pictures over a slow line.
func (s *slowReaders) response(rw *respWriter, client identity.Client, conn *watchedConn) *pendingWrite {
	return &pendingWrite{
		s: s,
		// Apart from its connections, which must not end because many
		// responses wait on one.
		client:  "HTTP/2 " + identity.HostName(client.IP),
		patient: func() bool { return conn != nil && conn.sending(s.short) },
		cut: func() {
			rw.cut.Store(true)
			cutOff(rw.w)
		},
	}
}

// last is called when the handler of a response is about to return. The server
// would send the rest of it afterwards, a few kilobytes, which nobody watches.
func (p *pendingWrite) last(rw *respWriter) {
	if rw.bytes > 0 {
		_ = rw.FlushError()
	}
	p.stop()
}
