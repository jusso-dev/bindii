// Package identity resolves client identity: IP, TLS and HTTP/2 fingerprints,
// header fingerprints, network enrichment and a cross-IP correlation key.
package identity

import (
	"net/http"
	"net/netip"
	"strings"
)

// Client is the resolved identity of the party sending a request. Fields
// that could not be determined keep their zero value.
type Client struct {
	IP             netip.Addr
	IPSource       string // "remote_addr" | "x_forwarded_for" | "forwarded" | "proxy_protocol"
	JA4            string // e.g. t13d1516h2_8daaf6152771_e5627efa2ab1
	JA4Raw         string // only when identity.debug_capture is enabled
	H2Fingerprint  string // 12 hex chars of SHA-256 over the HTTP/2 fingerprint
	HeaderFP       string // 12 hex chars of SHA-256 over header names, order and version
	UserAgent      string // truncated to 256 bytes
	ASN            uint32
	ASNOrg         string
	Country        string       // ISO 3166-1 alpha-2
	Prefix         netip.Prefix // announced prefix if known, else /24 (IPv4) or /48 (IPv6)
	IsDatacenter   bool
	IsTorExit      bool
	CorrelationKey string // stable, salted key for cross-IP correlation
	// CommonKey reports that the correlation key is shared by many distinct
	// IPs (typically a popular browser), so correlation signals must carry
	// less weight.
	CommonKey bool
	// Embedded reports a request that a page of another site has made the
	// browser send, without a click. Whoever is behind it does not know.
	Embedded bool
	// OwnKey is the correlation key without that. What was decided on it applies all
	// the same, because anybody can claim the other.
	OwnKey string
	// Picture reports a request for a picture, a sound or a video on a page of this
	// site. Where people write for others, that can be any address they like.
	Picture bool
}

// In decisions on some of the requests of an address, these stand for the
// fingerprint: what pages of other sites make browsers send, and the pictures on
// pages of this one. They are no correlation keys.
const (
	Embedded = "embedded"
	Pictures = "pictures"
)

// Part returns which of these requests this is one of, or nothing.
func (c *Client) Part() string {
	switch {
	case c.Embedded:
		return Embedded
	case c.Picture:
		return Pictures
	}
	return ""
}

// picture reports what a browser asks for to show a picture or play something. As
// with embedded, it is no excuse.
func picture(h http.Header) bool {
	switch h.Get("Sec-Fetch-Dest") {
	case "image", "video", "audio", "track":
		return true
	}
	return false
}

// embedded reports a picture, a script, a frame or a form in the background that
// belongs to a page of another site, or a page that it has sent the visitor on to
// without a click. Browsers say so, and pages cannot change that. Anybody else can
// claim it, so it is no excuse: it only makes another client of the same address,
// that all such requests belong to.
func embedded(r *http.Request) bool {
	h := r.Header
	opened := h.Get("Sec-Fetch-Mode") == "navigate" && h.Get("Sec-Fetch-Dest") == "document" && h.Get("Sec-Fetch-User") == "?1"
	switch h.Get("Sec-Fetch-Site") {
	case "cross-site":
		return !opened
	case "none": // Chromium says so for what a page of another site has it load in advance
		return strings.HasPrefix(h.Get("Sec-Purpose"), "prefetch")
	case "": // and for a WebSocket only where the page is from, or null for a frame with a sandbox
		origin := h.Get("Origin")
		_, from, _ := strings.Cut(origin, "://")
		return origin != "" && strings.EqualFold(h.Get("Upgrade"), "websocket") && !strings.EqualFold(from, r.Host)
	}
	return false
}

// IP source values.
const (
	SourceRemoteAddr    = "remote_addr"
	SourceXForwardedFor = "x_forwarded_for"
	SourceForwarded     = "forwarded"
	SourceProxyProtocol = "proxy_protocol"
)

// MaxUserAgent bounds the stored User-Agent.
const MaxUserAgent = 256

// FromRemoteAddr returns a Client keyed by the TCP peer address only.
func FromRemoteAddr(remoteAddr string) Client {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return Client{}
	}
	ip := plainAddr(ap.Addr())
	return Client{IP: ip, IPSource: SourceRemoteAddr, Prefix: DefaultPrefix(ip)}
}

// DefaultPrefix is /24 for IPv4 and /48 for IPv6.
func DefaultPrefix(ip netip.Addr) netip.Prefix {
	if !ip.IsValid() {
		return netip.Prefix{}
	}
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, _ := ip.Prefix(bits)
	return p
}

// The prefixes for IPv4 addresses in IPv6 of RFC 6052 and RFC 8215.
var nat64, nat64Local = netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48")

// HostNet returns the addresses that one client on the internet can use as it
// likes: its IPv4 address, or the /64 of its IPv6 one, because every host has
// that many. An internal network has many people in one /64, and nobody outside
// has such an address, so there it is the address alone. So it is for IPv4
// clients of an application that only has IPv6: NAT64 puts all of them in one /64.
func HostNet(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	bits := ip.BitLen()
	if ip.Is6() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLoopback() && !nat64.Contains(ip) && !nat64Local.Contains(ip) {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}

// HostName returns HostNet as text: an address, or a /64.
func HostName(ip netip.Addr) string {
	p := HostNet(ip)
	switch {
	case !p.IsValid():
		return ""
	case p.IsSingleIP():
		return p.Addr().String()
	}
	return p.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Do not split a UTF-8 sequence.
	for n > 0 && s[n]&0xc0 == 0x80 {
		n--
	}
	return strings.Clone(s[:n]) // or all of it would stay in memory as long as this does
}

// plainAddr returns the address decisions and allowlists are written for:
// IPv4 rather than IPv4-mapped IPv6, and without the zone the kernel adds
// to link-local peers (fe80::1%eth0).
func plainAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }
