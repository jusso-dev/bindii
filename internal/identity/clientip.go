package identity

import (
	"net/http"
	"net/netip"
	"strings"
)

// maxForwardedHops bounds how many hops of a forwarding header are walked.
const maxForwardedHops = 32

// Forwarding header names accepted in ForwardedHeaders.
const (
	HeaderXForwardedFor = "x_forwarded_for"
	HeaderForwarded     = "forwarded"
)

// ClientIP resolves the client address using X-Forwarded-For only.
func ClientIP(peer netip.Addr, peerSource string, h http.Header, trusted []netip.Prefix) (netip.Addr, string) {
	return ClientIPFrom(peer, peerSource, h, trusted, nil)
}

// ClientIPFrom resolves the real client address. It starts from peer (the
// TCP peer, or the PROXY protocol source). When peer is a trusted proxy it
// walks the configured forwarding headers in order, each right to left,
// and returns the first address that is not itself trusted. Headers from
// untrusted peers are ignored.
//
// Only headers the operator's proxies actually set should be listed:
// common proxies append to X-Forwarded-For but pass a client's Forwarded
// header through untouched, so trusting Forwarded there would let any
// client choose its own address.
func ClientIPFrom(peer netip.Addr, peerSource string, h http.Header, trusted []netip.Prefix, order []string) (netip.Addr, string) {
	peer = plainAddr(peer)
	if !inPrefixes(peer, trusted) {
		return peer, peerSource
	}
	if len(order) == 0 {
		order = []string{HeaderXForwardedFor}
	}
	for _, name := range order {
		switch name {
		case HeaderForwarded:
			if fwd := h.Values("Forwarded"); len(fwd) > 0 {
				if ip, ok := walk(parseForwarded(fwd), trusted); ok {
					return ip, SourceForwarded
				}
			}
		case HeaderXForwardedFor:
			if xff := h.Values("X-Forwarded-For"); len(xff) > 0 {
				if ip, ok := walk(parseXFF(xff), trusted); ok {
					return ip, SourceXForwardedFor
				}
			}
		}
	}
	return peer, peerSource
}

// walk returns the rightmost address not in trusted. If every address is
// trusted, the leftmost is returned. Unparsable entries stop the walk,
// because nothing to their left can be trusted.
func walk(hops []string, trusted []netip.Prefix) (netip.Addr, bool) {
	var last netip.Addr
	for i := len(hops) - 1; i >= 0 && len(hops)-i <= maxForwardedHops; i-- {
		ip, ok := ParseHop(hops[i])
		if !ok {
			return last, last.IsValid()
		}
		last = ip
		if !inPrefixes(ip, trusted) {
			return ip, true
		}
	}
	return last, last.IsValid()
}

func parseXFF(values []string) []string {
	var out []string
	for _, v := range values {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// parseForwarded extracts the for= parameter of each Forwarded element.
func parseForwarded(values []string) []string {
	var out []string
	for _, v := range values {
		for _, elem := range splitQuoted(v, ',') {
			found := ""
			for _, pair := range splitQuoted(elem, ';') {
				k, val, ok := strings.Cut(strings.TrimSpace(pair), "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "for") {
					found = strings.Trim(strings.TrimSpace(val), `"`)
				}
			}
			out = append(out, found) // empty entries stop the walk
		}
	}
	return out
}

// splitQuoted splits s at sep outside double quotes. A quote left open is
// not one: a client can send it to swallow what the proxy appends after it,
// so then every separator counts.
func splitQuoted(s string, sep byte) []string {
	if strings.Count(s, `"`)%2 != 0 {
		return strings.Split(s, string(sep))
	}
	var out []string
	inQ := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQ = !inQ
		case sep:
			if !inQ {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// ParseHop parses an address with optional port, brackets for IPv6, or an
// RFC 7239 obfuscated identifier (rejected).
func ParseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return plainAddr(ap.Addr()), true
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if a, err := netip.ParseAddr(s); err == nil {
		return plainAddr(a), true
	}
	return netip.Addr{}, false
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	if !a.IsValid() {
		return false
	}
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
