package proxy

import (
	"math"
	"runtime/debug"
)

const (
	// connMemory is what a connection takes up, with TLS and what the garbage
	// collector has not got round to.
	connMemory = 64 << 10
	minConns   = 256
	// maxConnsUnknown applies where neither the memory nor the number of file
	// descriptors is known.
	maxConnsUnknown = 16384
)

// connLimit returns how many connections to keep open: as many as are
// configured, or as a quarter of the memory and of the file descriptors is
// enough for. Requests under way may be twice as many, and need a second
// descriptor for the application.
func connLimit(configured int) int {
	if configured > 0 {
		return configured
	}
	return autoConnLimit(memoryLimit(), fileLimit())
}

// autoConnLimit takes the limits in bytes and descriptors, or 0 if unknown.
func autoConnLimit(memory, files uint64) int {
	n := uint64(math.MaxInt32)
	if memory > 0 {
		n = min(n, memory/4/connMemory)
	}
	if files > 0 {
		n = min(n, files/4)
	}
	if memory == 0 && files == 0 {
		n = maxConnsUnknown
	}
	return int(max(n, minConns)) // #nosec G115 -- at most MaxInt32
}

// memoryLimit returns how much memory Bindii may use, or 0 if that is unknown.
func memoryLimit() uint64 {
	n := systemMemory()
	if l := debug.SetMemoryLimit(-1); l > 0 && l < math.MaxInt64 && (n == 0 || uint64(l) < n) {
		n = uint64(l) // GOMEMLIMIT
	}
	return n
}
