package bouncer

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/pkg/client"
)

// CheckHandler answers GET /check for Nginx auth_request, Caddy
// forward_auth and Traefik ForwardAuth: 200 to allow, 403 to deny.
type CheckHandler struct {
	Matcher *client.Matcher
	Client  *client.Client
	// Trusted are the reverse proxies allowed to name the client address.
	Trusted []netip.Prefix
	// Headers, in order, carry the client address from a trusted proxy.
	Headers []string
	// FailClosed denies every request while the Decision API has been
	// unreachable for longer than three resync intervals.
	FailClosed bool
	Log        *slog.Logger

	checks, denied atomic.Uint64
	warned         atomic.Int64 // when an unusable header was last logged
	blind          atomic.Int64 // when noteBlind last logged
}

// DefaultHeaders are the client address headers read by default. Only
// X-Forwarded-For, read right to left, cannot be spoofed by the client
// through any proxy configuration: proxies append the address they saw.
// X-Real-IP is safe only when the proxy overwrites it (Nginx and Caddy as
// documented, but not Traefik ForwardAuth, which passes client headers
// through), so it must be enabled explicitly with --headers.
var DefaultHeaders = []string{"X-Forwarded-For"}

func (h *CheckHandler) trusted(a netip.Addr) bool {
	for _, p := range h.Trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ClientIP returns the client address. Headers are only honoured when the
// request comes from a trusted proxy; X-Forwarded-For is read right to
// left, skipping trusted proxies. It returns false when a trusted proxy
// sent a header that does not say who the client is.
func (h *CheckHandler) ClientIP(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	peer = peer.Unmap().WithZone("")
	if !h.trusted(peer) {
		return peer, true
	}
	unusable := false
	for _, name := range h.Headers {
		vals := r.Header.Values(name)
		if len(vals) == 0 {
			continue
		}
		parts := strings.Split(strings.Join(vals, ","), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			// Some proxies write the port too (Azure Application Gateway,
			// IIS ARR).
			a, ok := identity.ParseHop(parts[i])
			if !ok {
				unusable = true
				break
			}
			if i > 0 && h.trusted(a) {
				continue
			}
			return a, true
		}
	}
	return peer, !unusable
}

// unknownClient handles a check for a client the proxy did not name in a
// usable way. Nothing can be enforced on such requests, which must not go
// unnoticed.
func (h *CheckHandler) unknownClient(r *http.Request) {
	now := time.Now().UnixNano()
	last := h.warned.Load()
	if h.Log == nil || now-last < int64(time.Minute) || !h.warned.CompareAndSwap(last, now) {
		return
	}
	h.Log.Error("the proxy's client address header cannot be read; its requests are not checked", "remote", r.RemoteAddr, "headers", h.Headers)
}

// noteBlind says, once an hour, that what is checked is the proxy and not its
// clients: it names none, or it is not one of those that may. Every client gets
// through then, and all seems well.
func (h *CheckHandler) noteBlind(r *http.Request, checked netip.Addr) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if h.Log == nil || err != nil || peer.Addr().Unmap().WithZone("") != checked {
		return
	}
	named := slices.ContainsFunc(h.Headers, func(name string) bool { return r.Header.Get(name) != "" })
	if named == h.trusted(checked) {
		return // it is its own client, or asks for itself
	}
	now := time.Now().UnixNano()
	last := h.blind.Load()
	if now-last < int64(time.Hour) || !h.blind.CompareAndSwap(last, now) {
		return
	}
	if named {
		h.Log.Warn("a proxy that is not in --trusted-proxies names a client, which is ignored: its own address is checked instead, and nobody behind it is denied", "remote", r.RemoteAddr)
		return
	}
	h.Log.Warn("the proxy sends no client address, so its own is checked and nobody behind it is denied; have it set one of the headers", "remote", r.RemoteAddr, "headers", h.Headers)
}

// ServeHTTP implements the check endpoint.
func (h *CheckHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		if h.FailClosed && h.Client != nil && !h.Client.Healthy() {
			http.Error(w, "decision API unreachable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
		return
	case "/check":
	default:
		http.NotFound(w, r)
		return
	}
	h.checks.Add(1)
	w.Header().Set("Cache-Control", "no-store")
	if h.FailClosed && h.Client != nil && !h.Client.Healthy() {
		h.denied.Add(1)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ip, ok := h.ClientIP(r)
	if !ok {
		h.unknownClient(r)
	} else {
		h.noteBlind(r, ip)
	}
	if !ok && h.FailClosed || ok && h.Matcher.Blocked(ip) {
		h.denied.Add(1)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// Stats returns check and deny counts.
func (h *CheckHandler) Stats() (checks, denied uint64) { return h.checks.Load(), h.denied.Load() }
