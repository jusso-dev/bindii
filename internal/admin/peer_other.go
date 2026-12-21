//go:build !linux && !darwin

package admin

import "net"

// peerIdentity names the process at the other end of a Unix socket.
func peerIdentity(net.Conn) string { return "socket" }
