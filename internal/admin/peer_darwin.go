//go:build darwin

package admin

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// peerIdentity names the process at the other end of a Unix socket.
func peerIdentity(c net.Conn) string {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return "socket"
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return "socket"
	}
	var cred *unix.Xucred
	_ = raw.Control(func(fd uintptr) {
		cred, err = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED) // #nosec G115 -- fd fits in int
	})
	if err != nil || cred == nil {
		return "socket"
	}
	return fmt.Sprintf("socket uid=%d", cred.Uid)
}
