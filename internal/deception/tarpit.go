package deception

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/stopwrite"
)

// TarpitOptions configure a Tarpit.
type TarpitOptions struct {
	DripBytes        int
	DripInterval     time.Duration
	MaxDuration      time.Duration
	MaxConnections   int
	MaxPerIP         int
	MaxTotalBufferMB int
}

// TarpitStats are counters for metrics and the admin API.
type TarpitStats struct {
	Active          int64
	Served          uint64         // connections tarpitted
	Fallbacks       uint64         // limits reached; answered immediately
	EarlyDisconnect uint64         // client gave up before max duration
	HeldSeconds     float64        // total connection time held
	TopIPs          map[string]int // active connections per IP, or IPv6 /64 (at most 20)
}

// DisconnectFunc is told when a tarpitted client disconnects early. Agents
// often set short timeouts and retry, so early disconnect followed by a
// retry is itself a signal.
type DisconnectFunc func(ip netip.Addr, held time.Duration)

// Tarpit drips responses slowly to flagged clients while holding strict
// resource limits. It uses one goroutine per tarpitted connection (the
// request's own handler goroutine), which is simple and is bounded by
// MaxConnections; a shared timer wheel would only pay off at connection
// counts far above the default limit.
type Tarpit struct {
	opts      TarpitOptions
	active    atomic.Int64
	bufBytes  atomic.Int64
	served    atomic.Uint64
	fallbacks atomic.Uint64
	early     atomic.Uint64
	heldNanos atomic.Int64

	// draining ends when Drain is called.
	draining context.Context
	drain    context.CancelFunc

	mu    sync.Mutex
	perIP map[netip.Prefix]int // see clientNet

	onDisconnect atomic.Pointer[DisconnectFunc]
}

// NewTarpit returns a tarpit with the given limits.
func NewTarpit(o TarpitOptions) *Tarpit {
	if o.DripBytes <= 0 {
		o.DripBytes = 8
	}
	if o.DripInterval <= 0 {
		o.DripInterval = 5 * time.Second
	}
	if o.MaxDuration <= 0 {
		o.MaxDuration = 10 * time.Minute
	}
	if o.MaxConnections <= 0 {
		o.MaxConnections = 500
	}
	if o.MaxPerIP <= 0 {
		o.MaxPerIP = 5
	}
	if o.MaxTotalBufferMB <= 0 {
		o.MaxTotalBufferMB = 16
	}
	draining, drain := context.WithCancel(context.Background())
	return &Tarpit{opts: o, perIP: map[netip.Prefix]int{}, draining: draining, drain: drain}
}

// Options returns the limits.
func (t *Tarpit) Options() TarpitOptions { return t.opts }

// OnDisconnect registers the early-disconnect callback.
func (t *Tarpit) OnDisconnect(f DisconnectFunc) { t.onDisconnect.Store(&f) }

// ErrTarpitFull reports that a limit was reached.
var ErrTarpitFull = errors.New("tarpit full")

// clientNet is what MaxPerIP counts: an address, or the /64 of an IPv6 one,
// because every host has that many and could take all slots with them.
func clientNet(ip netip.Addr) netip.Prefix {
	bits := ip.BitLen()
	if ip.Is6() && !ip.Is4In6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}

// acquire reserves a slot for ip with a body of n bytes.
func (t *Tarpit) acquire(ip netip.Addr, n int) bool {
	from := clientNet(ip)
	if t.active.Add(1) > int64(t.opts.MaxConnections) {
		t.active.Add(-1)
		return false
	}
	limit := int64(t.opts.MaxTotalBufferMB) << 20
	if t.bufBytes.Add(int64(n)) > limit {
		t.bufBytes.Add(-int64(n))
		t.active.Add(-1)
		return false
	}
	t.mu.Lock()
	if t.perIP[from] >= t.opts.MaxPerIP {
		t.mu.Unlock()
		t.bufBytes.Add(-int64(n))
		t.active.Add(-1)
		return false
	}
	t.perIP[from]++
	t.mu.Unlock()
	return true
}

func (t *Tarpit) release(ip netip.Addr, n int) {
	from := clientNet(ip)
	t.mu.Lock()
	if t.perIP[from] <= 1 {
		delete(t.perIP, from)
	} else {
		t.perIP[from]--
	}
	t.mu.Unlock()
	t.bufBytes.Add(-int64(n))
	t.active.Add(-1)
}

// Serve drips body to the client. It writes status and headers at once,
// then DripBytes every DripInterval, flushing each chunk with a write
// deadline, until the body is exhausted, MaxDuration passes or the client
// disconnects. When a limit is reached it returns ErrTarpitFull without
// writing anything, so the caller can send an immediate response.
//
// Long bodies are cycled rather than buffered: body is the only buffer.
func (t *Tarpit) Serve(w http.ResponseWriter, r *http.Request, ip netip.Addr, status int, header http.Header, body []byte) error {
	if len(body) == 0 {
		body = []byte(" ")
	}
	if t.draining.Err() != nil || !t.acquire(ip, len(body)) {
		t.fallbacks.Add(1)
		return ErrTarpitFull
	}
	start := time.Now()
	defer func() {
		held := time.Since(start)
		t.heldNanos.Add(int64(held))
		t.release(ip, len(body))
	}()
	t.served.Add(1)

	h := w.Header()
	for k, v := range header {
		h[k] = v
	}
	h.Del("Content-Length") // the body is streamed
	h.Set("Cache-Control", "no-store")
	rc := http.NewResponseController(w)
	ctx, cancel := context.WithTimeout(r.Context(), t.opts.MaxDuration)
	defer cancel()
	// Every write, including the headers, has a deadline so a client that
	// stops reading cannot pin a slot. A hard stop at MaxDuration closes
	// the connection even if a write is blocked.
	_ = rc.SetWriteDeadline(time.Now().Add(2 * t.opts.DripInterval))
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	defer stopwrite.When(ctx, rc)()
	defer context.AfterFunc(t.draining, cancel)()
	w.WriteHeader(status)
	if err := rc.Flush(); err != nil {
		t.disconnect(ip, start)
		return nil
	}
	tick := time.NewTicker(t.opts.DripInterval)
	defer tick.Stop()
	off := 0
	for {
		select {
		case <-ctx.Done():
			if r.Context().Err() != nil {
				t.disconnect(ip, start)
			}
			return nil
		case <-tick.C:
			end := off + t.opts.DripBytes
			chunk := make([]byte, 0, t.opts.DripBytes)
			for i := off; i < end; i++ {
				chunk = append(chunk, body[i%len(body)])
			}
			off = end % len(body)
			// Each drip has its own write deadline, so a client that stops
			// reading (reverse slowloris) is cleaned up promptly.
			_ = rc.SetWriteDeadline(time.Now().Add(2 * t.opts.DripInterval))
			if _, err := w.Write(chunk); err != nil { // #nosec G705 -- fixed tarpit or template body
				if ctx.Err() == nil || r.Context().Err() != nil {
					t.disconnect(ip, start)
				}
				return nil
			}
			if err := rc.Flush(); err != nil {
				if ctx.Err() == nil || r.Context().Err() != nil {
					t.disconnect(ip, start)
				}
				return nil
			}
		}
	}
}

func (t *Tarpit) disconnect(ip netip.Addr, start time.Time) {
	t.early.Add(1)
	if f := t.onDisconnect.Load(); f != nil {
		(*f)(ip, time.Since(start))
	}
}

// Drain lets go of every client and holds no more: later ones get the
// immediate response. Call it before shutting the HTTP server down, which
// would otherwise wait for them, up to MaxDuration.
func (t *Tarpit) Drain() { t.drain() }

// Stats returns counters.
func (t *Tarpit) Stats() TarpitStats {
	st := TarpitStats{
		Active: t.active.Load(), Served: t.served.Load(), Fallbacks: t.fallbacks.Load(),
		EarlyDisconnect: t.early.Load(), HeldSeconds: float64(t.heldNanos.Load()) / 1e9, TopIPs: map[string]int{},
	}
	t.mu.Lock()
	for from, n := range t.perIP {
		if len(st.TopIPs) >= 20 {
			break
		}
		name := from.String()
		if from.IsSingleIP() {
			name = from.Addr().String()
		}
		st.TopIPs[name] = n
	}
	t.mu.Unlock()
	return st
}

// BufferBytes returns bytes currently reserved by active tarpits.
func (t *Tarpit) BufferBytes() int64 { return t.bufBytes.Load() }
