//go:build unix

package proxy

import "golang.org/x/sys/unix"

// fileLimit returns how many descriptors the process may have open. Go raises
// the soft limit to the hard one when it starts.
func fileLimit() uint64 {
	var l unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &l) != nil || uint64(l.Cur) > 1<<30 { //nolint:unconvert // signed on some systems
		return 0 // it may have none
	}
	return uint64(l.Cur) //nolint:unconvert // signed on some systems
}
