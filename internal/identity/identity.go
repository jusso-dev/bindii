// Package identity resolves client identity: IP, TLS and HTTP/2 fingerprints
// and network enrichment.
package identity

import (
	"net"
	"net/netip"
)

// Client is the resolved identity of the party sending a request. Fields
// that could not be determined keep their zero value.
type Client struct {
	IP       netip.Addr
	IPSource string // "remote_addr" | "x_forwarded_for" | "forwarded" | "proxy_protocol"
}

// IP source values.
const (
	SourceRemoteAddr    = "remote_addr"
	SourceXForwardedFor = "x_forwarded_for"
	SourceForwarded     = "forwarded"
	SourceProxyProtocol = "proxy_protocol"
)

// FromRemoteAddr returns a Client keyed by the TCP peer address only.
func FromRemoteAddr(remoteAddr string) Client {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return Client{}
	}
	return Client{IP: ap.Addr().Unmap(), IPSource: SourceRemoteAddr}
}

// HelloCaptureListener is the hook point for capturing TLS ClientHello
// bytes beneath crypto/tls. It currently passes connections through
// unchanged; ClientHello capture is added with TLS fingerprinting.
type HelloCaptureListener struct {
	net.Listener
}

// NewHelloCaptureListener wraps ln.
func NewHelloCaptureListener(ln net.Listener) *HelloCaptureListener {
	return &HelloCaptureListener{Listener: ln}
}
