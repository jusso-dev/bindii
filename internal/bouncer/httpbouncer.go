package bouncer

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"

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

	checks, denied atomic.Uint64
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
// left, skipping trusted proxies.
func (h *CheckHandler) ClientIP(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	peer = peer.Unmap()
	if !h.trusted(peer) {
		return peer, true
	}
	for _, name := range h.Headers {
		vals := r.Header.Values(name)
		if len(vals) == 0 {
			continue
		}
		parts := strings.Split(strings.Join(vals, ","), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
			if err != nil {
				break
			}
			a = a.Unmap()
			if i > 0 && h.trusted(a) {
				continue
			}
			return a, true
		}
	}
	return peer, true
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
	if ok && h.Matcher.Blocked(ip) {
		h.denied.Add(1)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// Stats returns check and deny counts.
func (h *CheckHandler) Stats() (checks, denied uint64) { return h.checks.Load(), h.denied.Load() }
