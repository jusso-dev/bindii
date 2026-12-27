//go:build unix

package proxy

import "golang.org/x/sys/unix"

// fileLimit returns how many descriptors the process may have open. Go raises
// the soft limit to the hard one when it starts.
func fileLimit() uint64 {
	var l unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &l) != nil { // a sandbox may forbid to ask
		return openFiles("/proc/self/limits")
	}
	return uint64(l.Cur) //nolint:unconvert // signed on some systems
}
