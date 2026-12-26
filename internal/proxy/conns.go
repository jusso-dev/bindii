package proxy

import (
	"cmp"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/logging"
)

// connTable keeps the connections of clients within what there is memory and
// file descriptors for. A connection costs tens of kilobytes, also when nothing
// happens on it, and a single client can open tens of thousands.
//
// Beyond the limit, those go that only wait for a request, which browsers and
// load balancers are prepared for. Whoever has most of them loses them first,
// so others hardly notice. Requests under way are ended at twice the limit at
// the earliest, and only those of a client on the internet that has a big part
// of all.
type connTable struct {
	limit  int
	exempt func(netip.Addr) bool // proxies in front, which have the connections of many
	log    *slog.Logger
	quiet  *logging.ErrorLimiter

	// load counts connections, and what request adds.
	load   atomic.Int64
	closed atomic.Uint64

	looking atomic.Bool // there were too many, and somebody sees to it

	mu   sync.Mutex
	open map[*watchedConn]struct{}
}

const (
	// waits is how long a connection has to have waited for a request to be
	// closed for it.
	waits = time.Second
	// lookAgain is how often to look while there are too many.
	lookAgain = 100 * time.Millisecond
)

func newConnTable(limit int, exempt func(netip.Addr) bool, log *slog.Logger) *connTable {
	return &connTable{limit: limit, exempt: exempt, log: log, quiet: logging.NewErrorLimiter(time.Minute), open: map[*watchedConn]struct{}{}}
}

// watchedConn is the connection of a client, beneath TLS and all else.
type watchedConn struct {
	net.Conn
	addr    netip.Addr
	client  string
	table   *connTable
	pending pendingWrite
	idle    atomic.Int64 // since when there is no request, in ticks, or 0 while there is one
	sent    atomic.Int64 // when the client last took a part of a response, in ticks
	more    atomic.Int64 // what its requests under way count
}

// Write watches that the client reads.
func (c *watchedConn) Write(b []byte) (int, error) {
	c.pending.begin()
	defer c.pending.end()
	n, err := c.Conn.Write(b)
	if n >= aPart {
		c.sent.Store(ticks())
	}
	return n, err
}

// aPart is more than HTTP/2 sends to keep a connection going.
const aPart = 1 << 10

// sending reports whether a part of a response is on its way to the client, or
// has been within a time.
func (c *watchedConn) sending(within time.Duration) bool {
	sent := c.sent.Load()
	return c.pending.since.Load() != 0 || sent != 0 && time.Duration(ticks()-sent) < within
}

// Close closes the connection.
func (c *watchedConn) Close() error {
	c.pending.stop()
	c.table.remove(c)
	return c.Conn.Close()
}

// reset closes the connection and drops what has not been sent. The system
// would go on for minutes to offer it to the client otherwise.
func (c *watchedConn) reset() {
	if t, ok := c.Conn.(*net.TCPConn); ok {
		_ = t.SetLinger(0)
	}
	_ = c.Conn.Close()
}

// listener returns ln with both a watch on how many connections there are and
// on what is written to them.
func (t *connTable) listener(ln net.Listener, readers *slowReaders) net.Listener {
	return watchedListener{ln, t, readers}
}

type watchedListener struct {
	net.Listener
	table   *connTable
	readers *slowReaders
}

// Accept implements net.Listener.
func (l watchedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.table.add(c, l.readers), nil
}

func (t *connTable) add(c net.Conn, readers *slowReaders) *watchedConn {
	w := &watchedConn{Conn: c, table: t, client: c.RemoteAddr().String()}
	if ap, err := netip.ParseAddrPort(w.client); err == nil {
		w.addr = ap.Addr().Unmap()
		w.client = identity.HostName(w.addr)
	}
	// A proxy in front has the connections of many, and limits of its own.
	w.pending.s, w.pending.client, w.pending.cut, w.pending.patient = readers, w.client, w.reset, func() bool { return t.exempt(w.addr) }
	w.idle.Store(ticks())
	t.mu.Lock()
	t.open[w] = struct{}{}
	t.mu.Unlock()
	t.grown(1)
	return w
}

func (t *connTable) remove(w *watchedConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.open[w]; ok {
		delete(t.open, w)
		t.load.Add(-1)
	}
}

func (t *connTable) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.open)
}

// state is told by the server what happens on a connection.
func (t *connTable) state(c net.Conn, st http.ConnState) {
	w, ok := identity.Inner(c).(*watchedConn)
	if !ok {
		return
	}
	switch st {
	case http.StateActive:
		w.idle.Store(0)
	case http.StateIdle:
		w.idle.Store(ticks())
	}
}

// request counts a request for what it takes up besides the connection: over
// HTTP/2 there can be hundreds on one, and the beginning of a body is kept to
// be inspected. The function returned is called when it is done.
func (t *connTable) request(w *watchedConn, r *http.Request) (done func()) {
	n := int64(0)
	if r.ProtoMajor == 2 {
		n++
	}
	if r.ContentLength != 0 {
		n++
	}
	if n == 0 {
		return func() {}
	}
	w.more.Add(n)
	t.grown(n)
	return func() {
		w.more.Add(-n)
		t.load.Add(-n)
	}
}

func (t *connTable) grown(n int64) {
	t.load.Add(n)
	t.look()
}

// look closes connections if there are too many. It goes on until there are
// not: those that are busy or new now may wait for a request soon.
func (t *connTable) look() {
	for t.load.Load() > int64(t.limit) && t.looking.CompareAndSwap(false, true) {
		t.relieve()
		if t.load.Load() > int64(t.limit) {
			time.AfterFunc(lookAgain, func() {
				t.looking.Store(false)
				t.look()
			})
			return
		}
		t.looking.Store(false)
	}
}

// relieve closes connections.
func (t *connTable) relieve() {
	t.mu.Lock()
	all := make([]*watchedConn, 0, len(t.open))
	for w := range t.open {
		all = append(all, w)
	}
	t.mu.Unlock()
	total, of := 0, map[string]int{}
	weight := func(w *watchedConn) int { return 1 + int(w.more.Load()) }
	for _, w := range all {
		n := weight(w)
		total += n
		of[w.client] += n
	}
	most, n := "", 0
	for c, m := range of {
		if m > n {
			most, n = c, m
		}
	}
	open, closed := total, 0
	end := func(w *watchedConn, how func()) {
		m := weight(w)
		total -= m
		of[w.client] -= m
		closed++
		t.remove(w) // the server takes a moment to notice
		how()
	}

	type idle struct {
		*watchedConn
		had   int // connections of the client
		since int64
	}
	var waiting []idle
	before := ticks() - int64(waits)
	for _, w := range all {
		if s := w.idle.Load(); s != 0 && s < before {
			waiting = append(waiting, idle{w, of[w.client], s})
		}
	}
	slices.SortFunc(waiting, func(a, b idle) int {
		return cmp.Or(cmp.Compare(b.had, a.had), cmp.Compare(a.since, b.since))
	})
	for _, w := range waiting {
		if total <= t.limit*9/10 {
			break
		}
		if w.idle.Load() == w.since { // no request has come meanwhile
			end(w.watchedConn, func() { _ = w.Close() })
		}
	}

	if total > 2*t.limit {
		busy := []*watchedConn{}
		for _, w := range all {
			if w.idle.Load() == 0 && of[w.client] > t.limit/4 && !t.exempt(w.addr) {
				busy = append(busy, w)
			}
		}
		slices.SortFunc(busy, func(a, b *watchedConn) int {
			return cmp.Or(cmp.Compare(of[b.client], of[a.client]), cmp.Compare(b.more.Load(), a.more.Load()))
		})
		for _, w := range busy {
			if total <= t.limit*9/5 {
				break
			}
			if of[w.client] > t.limit/4 {
				end(w, w.reset)
			}
		}
	}
	t.closed.Add(uint64(closed)) // #nosec G115 -- a count
	if (closed > 0 || total > 2*t.limit) && t.quiet.Allow("connections") {
		t.log.Warn("too many open connections", "open", open, "limit", t.limit, "closed", closed, "most_from", most, "of_these", n)
	}
}
