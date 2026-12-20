package identity

import "net"

// NewTLSPlainCaptureListener wraps the listener returned by
// tls.NewListener(NewHelloCaptureListener(...)) to record the first
// decrypted client bytes (HTTP/2 preface, HTTP/1 headers).
//
// It relies on net/http (Go 1.27 and later, the module's minimum) detecting
// TLS through the ConnectionState and HandshakeContext methods, so HTTP/2
// negotiation and Request.TLS work with a wrapped *tls.Conn.
// TestCaptureKeepsTLSSemantics guards this.
func NewTLSPlainCaptureListener(ln net.Listener) net.Listener {
	return &PlainCaptureListener{Listener: ln, aboveTLS: true}
}
