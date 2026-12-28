package proxy

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// Router routes requests by host and path prefix to upstream reverse
// proxies. It is immutable; reloads build a new Router.
type Router struct {
	routes     []*route
	transports []*http.Transport
}

type route struct {
	label    string // route template for metrics: host and path prefix from config
	host     string // "" for any, "*.example.com" suffix form stored as ".example.com"
	wildcard bool
	prefix   string
	proxy    *httputil.ReverseProxy
}

// RouterOptions configure a Router.
type RouterOptions struct {
	Routes                []config.Route
	DefaultUpstream       string
	PreserveHost          bool // on every route
	ResponseHeaderTimeout time.Duration
	IdleConnTimeout       time.Duration
	TrustedProxies        []netip.Prefix
	Log                   *slog.Logger
	// ErrorObserver is told about upstream failures. Upstream errors are
	// never inspection errors and never trip the breaker.
	ErrorObserver func(r *http.Request, err error)
}

// NewRouter builds a router. With no routes every request goes to the
// default upstream.
func NewRouter(o RouterOptions) (*Router, error) {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	routes := effectiveRoutes(o.Routes, o.DefaultUpstream, o.PreserveHost)
	rt := &Router{}
	cache := map[string]*http.Transport{}
	for _, cr := range routes {
		u, err := url.Parse(cr.Upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid upstream %q", cr.Upstream)
		}
		key := fmt.Sprintf("%s|%t", u.Scheme+"://"+u.Host, cr.H2C)
		tr := cache[key]
		if tr == nil {
			tr = newTransport(o, cr.H2C)
			cache[key] = tr
			rt.transports = append(rt.transports, tr)
		}
		r := &route{prefix: cr.PathPrefix, label: routeLabel(cr)}
		r.host, r.wildcard = routeHost(cr)
		r.proxy = newReverseProxy(u, tr, cr.PreserveHost, o)
		rt.routes = append(rt.routes, r)
	}
	// Most specific first: exact host, wildcard host, any host; then the
	// longest path prefix.
	sort.SliceStable(rt.routes, func(i, j int) bool {
		a, b := rt.routes[i], rt.routes[j]
		if ra, rb := hostRank(a), hostRank(b); ra != rb {
			return ra < rb
		}
		if a.wildcard && b.wildcard && len(a.host) != len(b.host) {
			return len(a.host) > len(b.host)
		}
		return len(a.prefix) > len(b.prefix)
	})
	return rt, nil
}

// effectiveRoutes returns the routes, or the one that there is without any.
func effectiveRoutes(routes []config.Route, upstream string, preserveHost bool) []config.Route {
	if len(routes) == 0 {
		return []config.Route{{Host: "*", PathPrefix: "/", Upstream: upstream, PreserveHost: preserveHost}}
	}
	routes = slices.Clone(routes)
	for i := range routes {
		routes[i].PreserveHost = routes[i].PreserveHost || preserveHost
	}
	return routes
}

// routeHost returns the name that a route is for, or the end of it, starting
// with a full stop, for a wildcard. It is empty for any name.
func routeHost(r config.Route) (name string, wildcard bool) {
	if r.Host == "*" {
		return "", false
	}
	name, wildcard = strings.CutPrefix(r.Host, "*")
	return hostName(name), wildcard
}

// redirectsInCircles reports whether an application sends a visitor to where they
// are, without giving them a cookie that could make a difference.
func redirectsInCircles(res *http.Response, target *url.URL) bool {
	r := res.Request
	if res.StatusCode < 300 || res.StatusCode > 399 || r.Method != http.MethodGet || len(res.Header["Set-Cookie"]) > 0 {
		return false
	}
	to, err := url.Parse(res.Header.Get("Location"))
	return err == nil && to.Host != "" && to.Scheme == r.Header.Get("X-Forwarded-Proto") && strings.EqualFold(to.Host, r.Header.Get("X-Forwarded-Host")) &&
		// The visitor does not see the path of the upstream.
		cmp.Or(to.EscapedPath(), "/") == cmp.Or(strings.TrimPrefix(r.URL.EscapedPath(), strings.TrimSuffix(target.EscapedPath(), "/")), "/") && to.RawQuery == r.URL.RawQuery
}

func routeLabel(r config.Route) string { return cmp.Or(r.Host, "*") + r.PathPrefix }

func hostRank(r *route) int {
	switch {
	case r.host != "" && !r.wildcard:
		return 0
	case r.wildcard:
		return 1
	}
	return 2
}

func newTransport(o RouterOptions, h2c bool) *http.Transport {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:                 nil, // never route upstream traffic through environment proxies
		DialContext:           dialAgain(d.DialContext),
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       o.IdleConnTimeout,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ResponseHeaderTimeout: o.ResponseHeaderTimeout,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true, // responses pass through as the upstream sent them
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if h2c {
		// The transport speaks only cleartext HTTP/2 to this upstream; with
		// HTTP/1 also enabled Go would pick HTTP/1 for http:// URLs. HTTP/1
		// Upgrade (WebSocket) cannot ride h2c, so WebSocket routes must not
		// set h2c (documented in docs/proxy.md).
		var p http.Protocols
		p.SetUnencryptedHTTP2(true)
		tr.Protocols = &p
	}
	return tr
}

func newReverseProxy(target *url.URL, tr *http.Transport, preserveHost bool, o RouterOptions) *httputil.ReverseProxy {
	trusted := o.TrustedProxies
	log := o.Log
	var circles sync.Once
	return &httputil.ReverseProxy{
		Transport:  newRetryTransport(tr, o.Log),
		BufferPool: copyBuffers,
		// Flush immediately for streaming responses (SSE, chunked) while
		// letting ReverseProxy batch ordinary bodies.
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			// ReverseProxy has dropped parameters that Go cannot parse, such
			// as ?q=50%. The application gets what the client sent, which is
			// also what was inspected.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.SetURL(target)
			// Trailers are not passed on. The server fills In.Trailer while
			// the transport may already be done with the request, and one
			// that arrives after the upstream has answered ends an HTTP/2
			// connection that other clients share.
			pr.Out.Trailer = nil
			canResend(pr.Out)
			if upgradesToHTTP(pr.Out.Header) {
				// The connection would carry requests past inspection.
				pr.Out.Header.Del("Upgrade")
				pr.Out.Header.Del("Connection")
			}
			if preserveHost {
				pr.Out.Host = pr.In.Host
			}
			// Rewrite starts from a copy without Forwarded or X-Forwarded-*.
			// Keep the inbound chain only from a trusted peer.
			if PeerTrusted(pr.In.RemoteAddr, trusted) {
				StripForwarded(pr.Out.Header, true)
				if v := pr.In.Header.Values("X-Forwarded-For"); len(v) > 0 {
					pr.Out.Header["X-Forwarded-For"] = append([]string(nil), v...)
				}
				if v := pr.In.Header.Values("Forwarded"); len(v) > 0 {
					pr.Out.Header["Forwarded"] = append([]string(nil), v...)
				}
				pr.SetXForwarded()
				if v := pr.In.Header.Get("X-Forwarded-Proto"); v == "http" || v == "https" {
					pr.Out.Header.Set("X-Forwarded-Proto", v)
				}
				if v := pr.In.Header.Get("X-Forwarded-Host"); v != "" {
					pr.Out.Header.Set("X-Forwarded-Host", v)
				}
				return
			}
			StripForwarded(pr.Out.Header, false)
			pr.SetXForwarded()
		},
		ModifyResponse: func(res *http.Response) error {
			if _, ok := res.Header["Content-Type"]; !ok {
				if rc, ok := FromContext(res.Request.Context()); ok && rc.writer != nil {
					rc.writer.Header()["Content-Type"] = nil // or the server guesses one
				}
			}
			if !preserveHost && redirectsInCircles(res, target) {
				circles.Do(func() {
					log.Warn("the application redirects a visitor to the address they asked for; it may need the visitor's Host header, see upstream.preserve_host in docs/proxy.md",
						"component", "proxy", "upstream", target.Host)
				})
			}
			// A proxy in front may speak HTTP/3 where Bindii does not.
			if !PeerTrusted(res.Request.RemoteAddr, trusted) {
				keepAltSvc(res.Header, res.Request.Header.Get("X-Forwarded-Host"))
			}
			// ReverseProxy adds an announced trailer to the header field of
			// the same name, and sends both values as the trailer. It keeps
			// apart those that were not announced.
			for k := range res.Trailer {
				if _, ok := res.Header[k]; ok {
					delete(res.Trailer, k)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if rc, ok := FromContext(r.Context()); ok && rc.timed != nil && rc.timed.tooSlow() {
				writeGeneric(w, http.StatusRequestTimeout) // the upstream is not at fault
				return
			}
			if errors.Is(r.Context().Err(), context.Canceled) {
				// The client went away while the upstream was at work, as
				// browsers do when their user moves on. Nothing failed. The
				// status is for a client that only stopped sending.
				if rc, ok := FromContext(r.Context()); ok {
					rc.abandoned = true
				}
				writeGeneric(w, http.StatusBadGateway)
				return
			}
			if o.ErrorObserver != nil {
				o.ErrorObserver(r, err)
			}
			status := http.StatusBadGateway
			if isTimeout(err) {
				status = http.StatusGatewayTimeout
			}
			log.Warn("upstream request failed", "component", "proxy", "upstream", target.Host, "method", r.Method, "error", err.Error())
			writeGeneric(w, status)
		},
		ErrorLog: slog.NewLogLogger(log.With("component", "proxy").Handler(), slog.LevelWarn),
	}
}

// upgradesToHTTP reports a request to switch the connection to another
// version of HTTP (h2c).
func upgradesToHTTP(h http.Header) bool {
	for _, v := range h.Values("Upgrade") {
		for _, p := range strings.Split(v, ",") {
			p = strings.ToLower(strings.TrimSpace(p))
			if name, _, _ := strings.Cut(p, "/"); name == "h2c" || name == "h2" || name == "http" {
				return true
			}
		}
	}
	return false
}

// StripForwarded removes the headers a proxy uses to describe the client:
// Forwarded, everything under X-Forwarded-, those in namesClient, and X-Script-Name, which
// some applications (pgAdmin, calibre-web) cut off the path. From a peer that is
// trusted they stay.
//
// Two things go whoever sends them, because a proxy in front passes on what the
// client sent. One is a path in X-Original-Url or X-Rewrite-Url, which some
// frameworks and servers serve instead of the one that was asked for, and
// inspected. A login service that nginx asks (auth_request) gets a whole
// address there, which stays. The other is any of these names with something
// else than hyphens: to CGI, WSGI and Rack an underscore is the same, and to PHP
// a full stop.
//
// Nor does anybody say where the application is mounted. Some servers for Python
// take it from SCRIPT_NAME or Daphne-Root-Path and cut it off the path: with
// /status there, /status/admin is /admin.
func StripForwarded(h http.Header, trusted bool) {
	for k, values := range h {
		name, lookalike := k, strings.ContainsFunc(k, notInNames)
		if lookalike {
			name = http.CanonicalHeaderKey(strings.Map(func(r rune) rune {
				if notInNames(r) {
					return '-'
				}
				return r
			}, k))
		}
		switch {
		case name == "Daphne-Root-Path" || lookalike && (name == "Script-Name" || name == "Path-Info"):
			delete(h, k)
		case name == "Forwarded" || namesClient[name] || name == "X-Script-Name" || strings.HasPrefix(name, "X-Forwarded-"):
			if lookalike || !trusted {
				delete(h, k)
			}
		case name == "X-Original-Url" || name == "X-Rewrite-Url":
			if lookalike || !trusted || slices.ContainsFunc(values, func(v string) bool {
				return !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://")
			}) {
				delete(h, k)
			}
		}
	}
}

// namesClient has the other headers in which proxies, clouds and CDNs name the
// client. Many applications and libraries believe any of them, some before
// X-Forwarded-For.
var namesClient = map[string]bool{
	"X-Real-Ip": true, "Client-Ip": true, "X-Client-Ip": true, "True-Client-Ip": true, "X-Cluster-Client-Ip": true,
	"X-Original-Forwarded-For": true, "Cf-Connecting-Ip": true, "Cf-Connecting-Ipv6": true, "Cf-Pseudo-Ipv4": true,
	"Fastly-Client-Ip": true, "Fly-Client-Ip": true, "X-Azure-Clientip": true, "X-Azure-Socketip": true, "X-Appengine-User-Ip": true,
	"X-Appengine-Remote-Addr": true, "Do-Connecting-Ip": true, "X-Envoy-External-Address": true, "Cloudfront-Viewer-Address": true,
	"X-Sucuri-Clientip": true, "Incap-Client-Ip": true, "X-Forwarded": true, "Forwarded-For": true, "Proxy-Client-Ip": true, "Wl-Proxy-Client-Ip": true,
	"X-Clientside": true, "X-Gt-Clientip": true, "X-Middleton-Ip": true, "X-Sp-Forwarded-Ip": true, "Ico-X-Forwarded-For": true,
	"X-Cdn-Any-Ip": true, "Remote-Ip": true,
}

// notInNames reports what the names of ordinary header fields do not have.
func notInNames(r rune) bool {
	return r != '-' && (r < '0' || r > '9') && (r|0x20 < 'a' || r|0x20 > 'z')
}

func isTimeout(err error) bool {
	var ne net.Error
	if ok := asNetError(err, &ne); ok && ne.Timeout() {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// ServeHTTP routes the request.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if rr := rt.match(r); rr != nil {
		if rc, ok := FromContext(r.Context()); ok {
			rc.Route = rr.label
		}
		rr.proxy.ServeHTTP(w, r)
		return
	}
	writeGeneric(w, http.StatusNotFound)
}

// RouteFor returns the route template a request would be sent to
// ("unmatched" when none).
func (rt *Router) RouteFor(r *http.Request) string {
	if rr := rt.match(r); rr != nil {
		return rr.label
	}
	return "unmatched"
}

func (rt *Router) match(r *http.Request) *route {
	host := hostName(hostOnly(r.Host))
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	for _, rr := range rt.routes {
		switch {
		case rr.host == "":
		case rr.wildcard:
			if !strings.HasSuffix(host, rr.host) || len(host) == len(rr.host) {
				continue
			}
		default:
			if host != rr.host {
				continue
			}
		}
		if prefixMatch(path, rr.prefix) {
			return rr
		}
	}
	return nil
}

// prefixMatch matches a path prefix on a segment boundary: "/v2" matches
// "/v2" and "/v2/x" but not "/v20". A prefix ending in "/" matches any path
// beneath it.
func prefixMatch(path, prefix string) bool {
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	if len(path) == len(prefix) || strings.HasSuffix(prefix, "/") {
		return true
	}
	return path[len(prefix)] == '/'
}

// CloseIdle releases idle upstream connections. Called after a reload
// replaces this router.
func (rt *Router) CloseIdle() {
	for _, t := range rt.transports {
		t.CloseIdleConnections()
	}
}

// hostName makes names of the same host equal: case does not matter, and
// neither does the full stop at the end of a complete name, which browsers
// send if it was typed.
func hostName(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return strings.Trim(h, "[]")
}

// PeerTrusted reports whether remoteAddr is inside one of the prefixes.
func PeerTrusted(remoteAddr string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ParseTrusted parses configured trusted proxy entries.
func ParseTrusted(entries []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(entries))
	for _, e := range entries {
		p, err := config.ParsePrefixOrAddr(e)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
