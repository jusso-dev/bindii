package identity

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// ResolverOptions configure a Resolver. They are reloadable through
// Resolver.Apply.
type ResolverOptions struct {
	TrustedProxies []netip.Prefix
	// ForwardedHeaders lists, in priority order, the forwarding headers
	// trusted proxies may set: "x_forwarded_for" and/or "forwarded".
	// Empty means x_forwarded_for only.
	ForwardedHeaders []string
	// JA4Header names a header carrying JA4 from a TLS-terminating load
	// balancer. It is honoured only from trusted proxies and is always
	// stripped before the request is forwarded.
	JA4Header             string
	IncludeUserAgent      bool
	IncludeAcceptLanguage bool
	DebugCapture          bool
}

// Resolver computes the full Client for a request from the connection's
// captured data, headers and enrichment.
type Resolver struct {
	opts       atomic.Pointer[ResolverOptions]
	enricher   *Enricher
	correlator *Correlator
}

// NewResolver builds a resolver. enricher and correlator may be nil.
func NewResolver(opts ResolverOptions, enricher *Enricher, correlator *Correlator) *Resolver {
	r := &Resolver{enricher: enricher, correlator: correlator}
	r.Apply(opts)
	return r
}

// Apply swaps in new options.
func (r *Resolver) Apply(o ResolverOptions) {
	o.JA4Header = http.CanonicalHeaderKey(strings.TrimSpace(o.JA4Header))
	r.opts.Store(&o)
}

// Trusts reports whether an address is that of a trusted proxy.
func (r *Resolver) Trusts(ip netip.Addr) bool {
	return slices.ContainsFunc(r.opts.Load().TrustedProxies, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// StripHeaders removes headers that must never reach the upstream (the
// configured JA4 header). Callers run it on every request, before and
// independently of Resolve, so paths that skip resolution cannot leak it.
func (r *Resolver) StripHeaders(req *http.Request) {
	if h := r.opts.Load().JA4Header; h != "" {
		req.Header.Del(h)
	}
}

// Resolve computes the client identity. Call StripHeaders afterwards (or
// on every request) so the JA4 header is not forwarded.
func (r *Resolver) Resolve(req *http.Request) Client {
	o := r.opts.Load()
	var c Client

	peer, peerSrc := netip.Addr{}, SourceRemoteAddr
	var tcpPeer netip.Addr
	ci, hasCI := ConnInfoFromContext(req.Context())
	if hasCI {
		peer, peerSrc = ci.PeerAddr()
		tcpPeer = ci.TCPPeer
	}
	if !peer.IsValid() {
		if ap, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
			peer, peerSrc = plainAddr(ap.Addr()), SourceRemoteAddr
		}
	}
	if !tcpPeer.IsValid() {
		tcpPeer = peer
	}
	c.IP, c.IPSource = ClientIPFrom(peer, peerSrc, req.Header, o.TrustedProxies, o.ForwardedHeaders)

	// What was captured from the connection of a proxy that forwards requests
	// is about the proxy: its handshake, and the headers of whoever was the
	// first on a connection that it keeps for everyone.
	own := c.IPSource != SourceXForwardedFor && c.IPSource != SourceForwarded
	var wireOrder []string
	if hasCI && own {
		c.JA4 = ci.JA4()
		c.H2Fingerprint = ci.H2Fingerprint()
		wireOrder = ci.HeaderOrder()
		if o.DebugCapture {
			c.JA4Raw = ci.JA4Raw()
		}
	}
	if o.JA4Header != "" {
		// A trusted load balancer's header is authoritative: when the LB
		// re-encrypts to Bindii, the locally captured JA4 is the LB's own
		// handshake, not the client's, also if it does not say for whom the
		// request is.
		if v := req.Header.Get(o.JA4Header); v != "" && inPrefixes(tcpPeer, o.TrustedProxies) && ValidJA4(v) {
			c.JA4 = v
			c.JA4Raw = ""
		}
	}
	c.HeaderFP = HeaderFingerprint(req, wireOrder)
	stackFP := ""
	if own { // the HTTP version is that of the connection, too
		stackFP = StackFingerprint(req, wireOrder)
	}
	c.UserAgent = truncate(req.Header.Get("User-Agent"), MaxUserAgent)
	c.Embedded = embedded(req)
	c.Picture = !c.Embedded && picture(req.Header)

	if r.enricher != nil {
		n := r.enricher.Lookup(c.IP)
		c.ASN, c.ASNOrg, c.Country, c.Prefix = n.ASN, n.ASNOrg, n.Country, n.Prefix
		c.IsDatacenter, c.IsTorExit = n.IsDatacenter, n.IsTorExit
	} else {
		c.Prefix = DefaultPrefix(c.IP)
	}

	if r.correlator != nil {
		ua, lang := "", ""
		if o.IncludeUserAgent {
			ua = NormaliseUserAgent(c.UserAgent)
		}
		if o.IncludeAcceptLanguage {
			lang = normaliseLanguage(req.Header.Get("Accept-Language"))
		}
		common := false
		if c.Embedded { // and what is popular without the mark is with it
			c.OwnKey = r.correlator.Key(c.JA4, c.H2Fingerprint, stackFP, ua, lang)
			common = r.correlator.ObserveInputs(c.OwnKey, c.JA4+"|"+c.H2Fingerprint+"|"+stackFP+"|"+ua+"|"+lang, c.IP)
			lang += "|" + Embedded
		}
		// The key uses the stack fingerprint, which stays constant for a
		// client across request types and keep-alive requests, rather than
		// HeaderFP, which varies per request.
		c.CorrelationKey = r.correlator.Key(c.JA4, c.H2Fingerprint, stackFP, ua, lang)
		c.CommonKey = r.correlator.ObserveInputs(c.CorrelationKey, c.JA4+"|"+c.H2Fingerprint+"|"+stackFP+"|"+ua+"|"+lang, c.IP) || common
	}
	return c
}

// ValidJA4 checks the JA4 syntax: a 10 character "a" section, then two
// 12 character lower-case hex sections.
func ValidJA4(s string) bool {
	if len(s) != 36 || s[10] != '_' || s[23] != '_' {
		return false
	}
	if s[0] != 't' && s[0] != 'q' && s[0] != 'd' {
		return false
	}
	for i := 1; i < 10; i++ {
		if !isAlnum(s[i]) {
			return false
		}
	}
	for _, part := range []string{s[11:23], s[24:36]} {
		for i := 0; i < len(part); i++ {
			c := part[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// DefaultCommonWindow is the sliding window for the common-key threshold.
const DefaultCommonWindow = 10 * time.Minute
