package proxy

import (
	"sync"
	"sync/atomic"
	"time"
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
	turns       int // how many of a client may wait for their turn
	long, short time.Duration

	mu sync.Mutex
	of map[string]int // how many wait, by client
	// total is how many wait in all. No client counts for more than few, or it
	// would take the long wait from everybody else.
	total int
	ended atomic.Uint64
}

func newSlowReaders() *slowReaders {
	return &slowReaders{often: 15 * time.Second, few: 20, many: 1000, turns: 250, long: 10 * time.Minute, short: time.Minute}
}

// tooLong counts a write of a client that waits, if it is seen for the first
// time, and reports whether it has waited for too long. Then it does not count
// any more, so that of many at the same moment only as many end as have to.
func (s *slowReaders) tooLong(client string, first bool, p patience, waited time.Duration) bool {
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
	patient := p == always || p == itsTurn && s.of[client] <= s.turns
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

// patience is why a write may wait for the long time.
type patience uint8

const (
	usual   patience = iota // because its client has few that do
	itsTurn                 // because others on the connection go first
	always                  // because it is for a proxy in front, not for one client
)

// pendingWrite watches the writes of one connection or response, of which there
// is one at a time.
type pendingWrite struct {
	// note, if set, is called once if a write has waited for noteAfter. Until it
	// returns, the write does not.
	note func()

	s       *slowReaders  // nil if nothing is ended
	who     func() string // the client
	cut     func()        // has the write fail, and those after it
	patient func() patience

	since  atomic.Int64 // when the one under way began, in ticks, or 0
	armed  atomic.Bool  // the timer runs, or there is nothing left to do
	noting atomic.Bool

	mu     sync.Mutex
	timer  *time.Timer
	client string // that it counts for, if it does
	done   bool
}

// noteAfter is how long a client may not read before what it has asked for is
// noted all the same. It has seen the status by then.
const noteAfter = time.Second

func (p *pendingWrite) begin() {
	p.since.Store(ticks())
	if !p.armed.Load() {
		p.arm()
	}
}

func (p *pendingWrite) end() {
	p.since.Store(0)
	if p.noting.Load() { // either this sees it, or look sees that the write is over
		p.mu.Lock()
		defer p.mu.Unlock()
	}
}

// period is how long to wait before the next look.
func (p *pendingWrite) period() time.Duration {
	switch {
	case p.s == nil:
		return noteAfter
	case p.note != nil:
		return min(noteAfter, p.s.often)
	}
	return p.s.often
}

func (p *pendingWrite) arm() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done || p.armed.Swap(true) {
		return
	}
	if p.timer == nil {
		p.timer = time.AfterFunc(p.period(), p.look)
	} else {
		p.timer.Reset(p.period())
	}
}

// look sees for how long the write that is under way has waited.
func (p *pendingWrite) look() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done {
		return
	}
	since := p.since.Load()
	waited := time.Duration(ticks() - since)
	if p.note != nil && since != 0 && waited >= p.period() {
		p.noting.Store(true)
		if p.since.Load() == since {
			p.note()
			p.note = nil
		}
		p.noting.Store(false)
	}
	if p.s == nil && p.note == nil {
		return
	}
	if since == 0 || p.s == nil || waited < p.s.often {
		p.uncount()
		if since == 0 {
			p.armed.Store(false)
			if p.since.Load() == 0 {
				return
			}
			p.armed.Store(true) // one has begun just now, and saw the timer running
		}
		p.timer.Reset(p.period())
		return
	}
	first := p.client == ""
	if first {
		p.client = p.who()
	}
	if p.s.tooLong(p.client, first, p.patient(), waited) {
		p.client = ""
		p.cut()
		p.finish()
		return
	}
	p.timer.Reset(p.period())
}

func (p *pendingWrite) uncount() {
	if p.client != "" {
		p.s.over(p.client)
		p.client = ""
	}
}

func (p *pendingWrite) finish() {
	p.done = true
	p.uncount()
	if p.timer != nil {
		p.timer.Stop()
	}
}

// stop ends the watch. When it returns, nothing is called any more.
func (p *pendingWrite) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.done {
		p.finish()
	}
}

// noted reports whether note has been called. It is not from now on.
func (p *pendingWrite) noted() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.note == nil {
		return true
	}
	p.note = nil
	return false
}

// response has the watch on a response end it if the client does not read it.
// That is for HTTP/2, where a client can refuse one and read others. In HTTP/1
// the connection has a watch.
//
// The responses on a connection share what the line to the client can carry. So
// long as something is being sent there, one that waits may just not have had its
// turn: it takes minutes to load a page with many pictures over a slow line.
func (s *slowReaders) response(rw *respWriter, client func() string, conn *watchedConn) {
	p := &rw.pending
	p.s = s
	// Apart from its connections, which must not end because many responses wait
	// on one.
	p.who = func() string { return "HTTP/2 " + client() }
	p.patient = func() patience {
		switch {
		case conn == nil:
			return usual
		case conn.exempt():
			return always
		case conn.sending(s.short):
			return itsTurn
		}
		return usual
	}
	p.cut = func() {
		rw.cut.Store(true)
		cutOff(rw.w)
	}
}

// last is called when the handler of a response is about to return. Over HTTP/2
// the server would send the rest of it afterwards, a few kilobytes, which nobody
// watches.
func (p *pendingWrite) last(rw *respWriter) {
	if p.s != nil && rw.bytes > 0 {
		_ = rw.FlushError()
	}
	p.stop()
}
