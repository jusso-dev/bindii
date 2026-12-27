package proxy

import (
	"math"
	"runtime/debug"
	"sync/atomic"
)

const (
	// connMemory is what a connection takes up at most, with a request over it
	// and what the garbage collector has not got round to. A request with a body
	// counts twice (see connTable.request).
	connMemory = 64 << 10
	// baseMemory is what Bindii takes up besides: 64 MB when nothing happens, and
	// up to 160 MB for the decisions and canaries that an attack brings about.
	baseMemory = 224 << 20
	minConns   = 256
	// maxConnsUnknown is the most where the memory or the number of file
	// descriptors is not known.
	maxConnsUnknown = 16384
)

// connLimit returns how many connections to keep open: as many as are
// configured, or as there is memory and descriptors for. There may be twice as
// many for a while (see connTable), so that takes two thirds of the memory that
// the state leaves, and four fifths of the descriptors: a request needs one for
// the application as well.
func connLimit(configured, stateMB int) int {
	if configured > 0 {
		return configured
	}
	return autoConnLimit(memoryLimit(), uint64(stateMB)<<20, fileLimit()) // #nosec G115 -- validated
}

// autoConnLimit takes the memory and that of the state in bytes, and the number
// of descriptors. What is 0 is unknown.
func autoConnLimit(memory, state, files uint64) int {
	n := uint64(math.MaxInt32)
	if memory > 0 {
		left := memory / 8
		if used := state + baseMemory; memory > used {
			left = max(left, memory-used)
		}
		n = min(n, left/3/connMemory)
	}
	if memory == 0 || files == 0 {
		n = min(n, maxConnsUnknown) // or one might be used up long before the other
	}
	n = max(n, minConns)
	if files > 0 {
		n = min(n, max(files/5, minConns/4))
	}
	return int(n) // #nosec G115 -- at most MaxInt32
}

// memoryLimit returns how much memory Bindii may use, or 0 if that is unknown.
func memoryLimit() uint64 {
	n := systemMemory()
	if l := debug.SetMemoryLimit(-1); l > 0 && l < math.MaxInt64 && l != collectLimit.Load() && (n == 0 || uint64(l) < n) {
		n = uint64(l) // GOMEMLIMIT
	}
	return n
}

// collectLimit is what CollectBefore has set.
var collectLimit atomic.Int64

// CollectBefore has the garbage collector work harder before the memory of the
// container or service is used up. Otherwise it waits until there is twice as
// much as was in use the last time, which may be more than there is, and the
// system ends the process. It returns the limit set, or 0 if there is none, or
// GOMEMLIMIT says another.
func CollectBefore() int64 {
	n := containerMemory()
	if n == 0 || n > math.MaxInt64 || debug.SetMemoryLimit(-1) != math.MaxInt64 {
		return 0
	}
	l := int64(n / 10 * 9)
	collectLimit.Store(l)
	debug.SetMemoryLimit(l)
	return l
}
