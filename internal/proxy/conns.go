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
// load balancers are prepared for. Whoever has most of them loses them first.
// Those of others go only if that helps: if the requests under way are too many
// by themselves, nothing is won by it. Such requests are ended at twice the
// limit at the earliest, and only those of a client on the internet that has a
// big part of all.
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
	// closed for it. A new request may be on its way over one that has waited
	// for less, or the first one over a slow line. Where a client has more
	// than aFew connections, or there are far too many in all, it is less.
	waits     = 10 * time.Second
	waitsLess = time.Second
	aFew      = 8 // a browser has six at most
	// lookAgain is how often to look while there are too many, unless it takes
	// more than a twentieth of the time.
	lookAgain = 100 * time.Millisecond
)

func newConnTable(limit int, exempt func(netip.Addr) bool, log *slog.Logger) *connTable {
	return &connTable{limit: limit, exempt: exempt, log: log, quiet: logging.NewErrorLimiter(time.Minute), open: map[*watchedConn]struct{}{}}
}

// watchedConn is the connection of a client, beneath TLS and all else.
type watchedConn struct {
	net.Conn
	from    atomic.Pointer[peer]
	table   *connTable
	pending pendingWrite
	idle    atomic.Int64 // since when there is no request, in ticks, or 0 while there is one
	sent    atomic.Int64 // when the client last took a part of a response, in ticks
	more    atomic.Int64 // what its requests under way count
	uploads atomic.Int64 // over HTTP/2, that may be long
}

// peer is who a connection comes from.
type peer struct {
	addr netip.Addr
	name string // of the client, see identity.HostName
}

// SetPeer is called when a proxy in front has said whose connection it is
// (PROXY protocol).
func (c *watchedConn) SetPeer(a netip.Addr) {
	a = a.Unmap()
	c.from.Store(&peer{a, identity.HostName(a)})
}

func (c *watchedConn) client() string { return c.from.Load().name }

func (c *watchedConn) exempt() bool { return c.table.exempt(c.from.Load().addr) }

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

// sending reports whether the client has taken a part of a response within a
// time, or one is on its way. That may last longer: the system takes more only
// when a good part of what it has is through.
func (c *watchedConn) sending(within time.Duration) bool {
	since := func(t int64, within time.Duration) bool { return t != 0 && time.Duration(ticks()-t) < within }
	return since(c.sent.Load(), within) || since(c.pending.since.Load(), 3*within)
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
	w := &watchedConn{Conn: c, table: t}
	from := c.RemoteAddr().String()
	if ap, err := netip.ParseAddrPort(from); err == nil {
		w.SetPeer(ap.Addr())
	} else {
		w.from.Store(&peer{name: from})
	}
	// A proxy in front has the connections of many, and limits of its own.
	w.pending.s, w.pending.who, w.pending.cut, w.pending.patient = readers, w.client, w.reset, func() patience {
		if w.exempt() {
			return always
		}
		return usual
	}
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
// be inspected. While there are long bodies over HTTP/2, the server keeps up to a
// megabyte for the connection that the application has not read yet. The
// function returned is called when it is done.
func (t *connTable) request(w *watchedConn, r *http.Request) (done func()) {
	n, long := int64(0), r.ProtoMajor == 2 && (r.ContentLength < 0 || r.ContentLength > connMemory)
	if long && w.uploads.Add(1) == 1 {
		w.more.Add(uploadCounts)
		t.grown(uploadCounts)
	}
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
		if long && w.uploads.Add(-1) == 0 {
			w.more.Add(-uploadCounts)
			t.load.Add(-uploadCounts)
		}
	}
}

// uploadCounts is what net/http keeps of what clients send over HTTP/2.
const uploadCounts = 1 << 20 / connMemory

func (t *connTable) grown(n int64) {
	t.load.Add(n)
	t.look()
}

// look closes connections if there are too many. It goes on until there are
// not: those that are busy or new now may wait for a request soon.
func (t *connTable) look() {
	for t.load.Load() > int64(t.limit) && t.looking.CompareAndSwap(false, true) {
		start := time.Now()
		t.relieve()
		if t.load.Load() > int64(t.limit) {
			time.AfterFunc(max(lookAgain, 20*time.Since(start)), func() {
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
	open := make([]*watchedConn, 0, len(t.open))
	for w := range t.open {
		open = append(open, w)
	}
	t.mu.Unlock()
	type conn struct {
		*watchedConn
		client string
		exempt bool
		had    int // what the client had
		since  int64
	}
	total, of := 0, map[string]int{}
	all := make([]conn, len(open))
	for i, w := range open {
		c := conn{watchedConn: w, client: w.client(), exempt: w.exempt(), since: w.idle.Load()}
		n := 1 + int(w.more.Load())
		total += n
		of[c.client] += n
		all[i] = c
	}
	before, closed, most := total, 0, ""
	for c, n := range of {
		if n > of[most] {
			most = c
		}
	}
	mostOf := of[most]
	end := func(c conn, how func()) {
		n := 1 + int(c.more.Load())
		total -= n
		of[c.client] -= n
		closed++
		// First, so that nobody sees that there are fewer and none closed.
		t.closed.Add(1)
		t.remove(c.watchedConn) // the server takes a moment to notice
		how()
	}
	// big is a client on the internet that has a big part of all.
	big := func(c conn) bool { return !c.exempt && of[c.client] > t.limit/4 }
	farTooMany := total > 2*t.limit

	var idle []conn
	now, enough := ticks(), t.limit*9/10
	for _, c := range all {
		least := waits
		switch {
		case c.exempt:
		case farTooMany && big(c):
			least = 0
		case farTooMany || of[c.client] > aFew:
			least = waitsLess
		}
		if c.had = of[c.client]; c.since != 0 && time.Duration(now-c.since) >= least {
			idle = append(idle, c)
		}
	}
	slices.SortFunc(idle, func(a, b conn) int {
		return cmp.Or(cmp.Compare(b.had, a.had), cmp.Compare(a.since, b.since))
	})
	// drop closes those of some clients until there are few enough, and keeps the
	// rest for later.
	drop := func(whose func(conn) bool, enough int) {
		rest := idle[:0:0]
		for _, c := range idle {
			switch {
			case total <= enough || !whose(c):
				rest = append(rest, c)
			case c.idle.Load() == c.since: // no request has come meanwhile
				end(c, func() { _ = c.Close() })
			}
		}
		idle = rest
	}
	everybody := func(conn) bool { return true }

	switch {
	case farTooMany:
		enough = t.limit * 9 / 5
		drop(big, enough)
		busy := slices.DeleteFunc(slices.Clone(all), func(c conn) bool { return c.idle.Load() != 0 || !big(c) })
		slices.SortFunc(busy, func(a, b conn) int {
			return cmp.Or(cmp.Compare(of[b.client], of[a.client]), cmp.Compare(b.more.Load(), a.more.Load()))
		})
		for _, c := range busy {
			if total > enough && big(c) {
				end(c, c.reset)
			}
		}
		if total-len(idle) <= enough { // or it would not help
			drop(everybody, enough)
		}
	case total-len(idle) <= t.limit:
		drop(everybody, enough)
	}
	if (closed > 0 || farTooMany) && t.quiet.Allow("connections") {
		t.log.Warn("too many open connections", "open", before, "limit", t.limit, "closed", closed, "most_from", most, "of_these", mostOf)
	}
}
