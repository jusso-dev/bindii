package identity

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Capture limits. Buffers are released once capture completes.
const (
	// helloCaptureLimit allows a maximal record plus header, and the large
	// post-quantum ClientHellos browsers now send split across records.
	helloCaptureLimit = 2*(16<<10) + 64
	plainCaptureLimit = 32 << 10 // decrypted client bytes (HTTP/2 preface or HTTP/1 headers)
)

// ConnInfo is per-connection identity data captured beneath net/http. It is
// computed once per connection and shared by all requests on it.
type ConnInfo struct {
	// Peer is the TCP peer, or the PROXY protocol source address. Use
	// PeerAddr to read it; it is set before any request is parsed.
	Peer       netip.Addr
	PeerSource string
	// TCPPeer is always the immediate TCP peer. Trust decisions about
	// headers (for example a load balancer's JA4 header) are made on it,
	// never on an address claimed by a PROXY header.
	TCPPeer netip.Addr

	mu    sync.Mutex
	hello []byte // raw ClientHello records, kept only with debug capture

	ja4, ja4Raw  string
	h2           string
	headerOrder  []string
	debugCapture bool
}

// JA4 returns the connection's JA4 fingerprint, or "" for plain HTTP or
// when the ClientHello could not be parsed.
func (ci *ConnInfo) JA4() string { ci.mu.Lock(); defer ci.mu.Unlock(); return ci.ja4 }

// JA4Raw returns the unhashed JA4 when debug capture is enabled.
func (ci *ConnInfo) JA4Raw() string { ci.mu.Lock(); defer ci.mu.Unlock(); return ci.ja4Raw }

// H2Fingerprint returns the HTTP/2 fingerprint hash, or "" when the
// connection is not HTTP/2 or could not be parsed.
func (ci *ConnInfo) H2Fingerprint() string { ci.mu.Lock(); defer ci.mu.Unlock(); return ci.h2 }

// HeaderOrder returns header names in wire order for the first HTTP/1.x
// request on the connection, when captured.
func (ci *ConnInfo) HeaderOrder() []string { ci.mu.Lock(); defer ci.mu.Unlock(); return ci.headerOrder }

// PeerAddr returns the peer address and its source.
func (ci *ConnInfo) PeerAddr() (netip.Addr, string) {
	ci.mu.Lock()
	defer ci.mu.Unlock()
	return ci.Peer, ci.PeerSource
}

func (ci *ConnInfo) setPeer(a netip.Addr, src string) {
	ci.mu.Lock()
	ci.Peer, ci.PeerSource = a, src
	ci.mu.Unlock()
}

// Fingerprints are parsed as soon as each capture completes (setHello,
// setPlain) and the raw bytes are released then, not at the first request.

// setHello parses the captured ClientHello and releases the bytes unless
// debug capture is on.
func (ci *ConnInfo) setHello(b []byte) {
	var ja4, raw string
	if body, more, err := ReadHelloMessage(b); err == nil && !more {
		if ch, err := ParseClientHello(body); err == nil {
			ja4 = ch.JA4()
			if ci.debugCapture {
				raw = ch.JA4Raw()
			}
		}
	}
	ci.mu.Lock()
	ci.ja4, ci.ja4Raw = ja4, raw
	if ci.debugCapture {
		ci.hello = b
	}
	ci.mu.Unlock()
}

// setPlain parses the first decrypted or cleartext client bytes and
// releases them.
func (ci *ConnInfo) setPlain(b []byte) {
	var h2 string
	var order []string
	if f := ParseH2Fingerprint(b); f != nil {
		h2 = f.Hash()
	} else {
		order, _ = parseHTTP1HeaderOrder(b)
	}
	ci.mu.Lock()
	ci.h2, ci.headerOrder = h2, order
	ci.mu.Unlock()
}

type connInfoKey struct{}

// ContextWithConnInfo stores ci on ctx. It is used from http.Server
// ConnContext.
func ContextWithConnInfo(ctx context.Context, ci *ConnInfo) context.Context {
	return context.WithValue(ctx, connInfoKey{}, ci)
}

// ConnInfoFromContext returns the ConnInfo for the request's connection.
func ConnInfoFromContext(ctx context.Context) (*ConnInfo, bool) {
	ci, ok := ctx.Value(connInfoKey{}).(*ConnInfo)
	return ci, ok
}

// infoCarrier is implemented by every capturing conn so ConnContext can
// find the ConnInfo from the outermost conn.
type infoCarrier interface {
	connInfo() *ConnInfo
}

// ConnContext is an http.Server ConnContext function that attaches the
// ConnInfo of capturing connections.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if ic, ok := c.(infoCarrier); ok {
		return ContextWithConnInfo(ctx, ic.connInfo())
	}
	return ctx
}

// Inner returns the connection that the listener beneath the capturing ones
// has accepted. If it has a method SetPeer, that is called with the address that
// a proxy in front has given (PROXY protocol).
func Inner(c net.Conn) net.Conn {
	switch t := c.(type) {
	case *plainConn:
		c = t.tlsConn.NetConn()
	case *tls.Conn:
		c = t.NetConn()
	}
	if t, ok := c.(*recordConn); ok {
		return t.Conn
	}
	return c
}

// TrustSet is a reloadable set of trusted proxy prefixes shared between
// the listeners and the resolver.
type TrustSet struct {
	p atomic.Pointer[[]netip.Prefix]
}

// NewTrustSet returns a set holding ps.
func NewTrustSet(ps []netip.Prefix) *TrustSet {
	t := &TrustSet{}
	t.Store(ps)
	return t
}

// Store replaces the prefixes.
func (t *TrustSet) Store(ps []netip.Prefix) {
	cp := append([]netip.Prefix(nil), ps...)
	t.p.Store(&cp)
}

// Load returns the current prefixes.
func (t *TrustSet) Load() []netip.Prefix {
	if t == nil {
		return nil
	}
	if p := t.p.Load(); p != nil {
		return *p
	}
	return nil
}

// Contains reports whether a is trusted.
func (t *TrustSet) Contains(a netip.Addr) bool { return inPrefixes(a, t.Load()) }

// CaptureOptions configure the capturing listeners.
type CaptureOptions struct {
	// ProxyProtocol accepts PROXY protocol v1/v2 headers from peers in
	// Trusted. A trusted peer must send one; other peers never may.
	ProxyProtocol *atomic.Bool
	Trusted       *TrustSet
	// DebugCapture keeps the raw ClientHello for the connection lifetime
	// and exposes JA4Raw.
	DebugCapture bool
	// HeaderTimeout bounds how long the PROXY header may take.
	HeaderTimeout time.Duration
}

// HelloCaptureListener wraps the raw TCP listener of a TLS listener. It
// reads an optional PROXY protocol header, then records the ClientHello
// bytes while passing them through unchanged to crypto/tls.
type HelloCaptureListener struct {
	net.Listener
	opts CaptureOptions
}

// NewHelloCaptureListener wraps ln.
func NewHelloCaptureListener(ln net.Listener, opts CaptureOptions) *HelloCaptureListener {
	return &HelloCaptureListener{Listener: ln, opts: opts}
}

// Accept implements net.Listener.
func (l *HelloCaptureListener) Accept() (net.Conn, error) {
	return accept(l.Listener, l.opts, true)
}

// PlainCaptureListener wraps a cleartext listener (or the listener returned
// by tls.NewListener) and records the first client bytes for HTTP/2 and
// HTTP/1 header fingerprinting. On a cleartext listener it also handles the
// PROXY protocol.
type PlainCaptureListener struct {
	net.Listener
	opts     CaptureOptions
	aboveTLS bool
}

// NewPlainCaptureListener wraps a cleartext TCP listener.
func NewPlainCaptureListener(ln net.Listener, opts CaptureOptions) *PlainCaptureListener {
	return &PlainCaptureListener{Listener: ln, opts: opts}
}

// Accept implements net.Listener.
func (l *PlainCaptureListener) Accept() (net.Conn, error) {
	if !l.aboveTLS {
		return accept(l.Listener, l.opts, false)
	}
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc, ok := c.(*tls.Conn)
	if !ok {
		return c, nil
	}
	ic, ok := tc.NetConn().(infoCarrier)
	if !ok {
		return c, nil
	}
	ci := ic.connInfo()
	return &plainConn{tlsConn: tc, ci: ci, limit: plainCaptureLimit}, nil
}

func accept(ln net.Listener, opts CaptureOptions, tlsLayer bool) (net.Conn, error) {
	c, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	ci := &ConnInfo{debugCapture: opts.DebugCapture, PeerSource: SourceRemoteAddr}
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		ci.Peer = plainAddr(ap.Addr())
		ci.TCPPeer = ci.Peer
	}
	rc := &recordConn{Conn: c, r: bufio.NewReaderSize(c, 512), ci: ci, tlsLayer: tlsLayer, opts: opts}
	if tlsLayer {
		rc.limit = helloCaptureLimit
	} else {
		rc.limit = plainCaptureLimit
	}
	// The PROXY header, if any, is read lazily on the first Read, on the
	// connection's own goroutine, so a slow or silent peer never stalls
	// Accept for other connections.
	rc.needProxy = opts.ProxyProtocol != nil && opts.ProxyProtocol.Load() && opts.Trusted.Contains(ci.Peer)
	return rc, nil
}

// recordConn records the first bytes read from the raw connection: the
// ClientHello on a TLS listener, or the start of the HTTP stream on a
// cleartext listener. Reads are never altered and parsing errors never
// affect the connection.
type recordConn struct {
	net.Conn
	r         *bufio.Reader
	ci        *ConnInfo
	opts      CaptureOptions
	tlsLayer  bool
	limit     int
	stopped   bool
	buf       []byte
	needProxy bool
	proxyErr  error
}

func (c *recordConn) connInfo() *ConnInfo { return c.ci }

// readProxy consumes the PROXY header. A trusted peer that sends no valid
// header within the timeout is a misconfiguration: the connection fails
// rather than guessing the client address.
func (c *recordConn) readProxy() error {
	c.needProxy = false
	timeout := c.opts.HeaderTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	// A timer closes the connection on timeout rather than setting a read
	// deadline, so deadlines that net/http or crypto/tls set on this
	// socket (for example the handshake timeout) are left untouched.
	t := time.AfterFunc(timeout, func() { _ = c.Close() })
	src, err := readProxyHeader(c.r)
	if !t.Stop() && err == nil {
		err = errProxyHeader // timer fired while the header completed
	}
	if err != nil {
		c.proxyErr = err
		_ = c.Close()
		return err
	}
	if src.IsValid() {
		c.ci.setPeer(plainAddr(src), SourceProxyProtocol)
		if p, ok := c.Conn.(interface{ SetPeer(netip.Addr) }); ok {
			p.SetPeer(plainAddr(src))
		}
	}
	return nil
}

func (c *recordConn) Read(p []byte) (int, error) {
	if c.proxyErr != nil {
		return 0, c.proxyErr
	}
	if c.needProxy {
		if err := c.readProxy(); err != nil {
			return 0, err
		}
	}
	n, err := c.r.Read(p)
	if n > 0 && !c.stopped {
		c.record(p[:n])
	}
	return n, err
}

func (c *recordConn) record(b []byte) {
	room := c.limit - len(c.buf)
	if room <= 0 {
		c.finish()
		return
	}
	if len(b) > room {
		b = b[:room]
	}
	c.buf = append(c.buf, b...)
	if c.tlsLayer {
		if _, more, err := ReadHelloMessage(c.buf); !more || err != nil {
			c.finish()
		}
		return
	}
	if helloDone(c.buf) {
		c.finish()
	}
}

func (c *recordConn) finish() {
	c.stopped = true
	if c.tlsLayer {
		c.ci.setHello(c.buf)
	} else {
		c.ci.setPlain(c.buf)
	}
	c.buf = nil
}

// helloDone reports whether a cleartext capture has enough bytes: the
// HTTP/2 preface plus a HEADERS frame, or the end of HTTP/1 headers.
func helloDone(b []byte) bool {
	if len(b) >= len(h2Preface) && string(b[:len(h2Preface)]) == h2Preface {
		return h2HeadersComplete(b)
	}
	return indexHeaderEnd(b) >= 0
}

// plainConn records decrypted client bytes above crypto/tls.
type plainConn struct {
	tlsConn *tls.Conn
	ci      *ConnInfo
	limit   int
	stopped bool
	buf     []byte
}

func (c *plainConn) connInfo() *ConnInfo { return c.ci }

func (c *plainConn) Read(p []byte) (int, error) {
	n, err := c.tlsConn.Read(p)
	if n > 0 && !c.stopped {
		room := c.limit - len(c.buf)
		chunk := p[:n]
		if len(chunk) > room {
			chunk = chunk[:room]
		}
		c.buf = append(c.buf, chunk...)
		if helloDone(c.buf) || len(c.buf) >= c.limit {
			c.stopped = true
			c.ci.setPlain(c.buf)
			c.buf = nil
		}
	}
	return n, err
}

func (c *plainConn) Write(p []byte) (int, error)        { return c.tlsConn.Write(p) }
func (c *plainConn) Close() error                       { return c.tlsConn.Close() }
func (c *plainConn) LocalAddr() net.Addr                { return c.tlsConn.LocalAddr() }
func (c *plainConn) RemoteAddr() net.Addr               { return c.tlsConn.RemoteAddr() }
func (c *plainConn) SetDeadline(t time.Time) error      { return c.tlsConn.SetDeadline(t) }
func (c *plainConn) SetReadDeadline(t time.Time) error  { return c.tlsConn.SetReadDeadline(t) }
func (c *plainConn) SetWriteDeadline(t time.Time) error { return c.tlsConn.SetWriteDeadline(t) }

// ConnectionState lets net/http treat the connection as TLS (it checks
// for this method to populate Request.TLS and negotiate HTTP/2).
func (c *plainConn) ConnectionState() tls.ConnectionState { return c.tlsConn.ConnectionState() }

// HandshakeContext runs the TLS handshake. net/http calls it for
// connections that expose ConnectionState.
func (c *plainConn) HandshakeContext(ctx context.Context) error {
	return c.tlsConn.HandshakeContext(ctx)
}

// NetConn returns the underlying raw connection.
func (c *plainConn) NetConn() net.Conn { return c.tlsConn.NetConn() }

var errProxyHeader = errors.New("proxy protocol: invalid header")

var _ io.Reader = (*recordConn)(nil)
