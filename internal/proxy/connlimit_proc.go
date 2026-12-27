package proxy

import (
	"math"
	"os"
	"path"
	"strconv"
	"strings"
)

// What Linux says in files is read here, for all systems, so that it is tested on
// all of them.

// cgroupMemory returns the lowest memory limit of the control groups that the
// process is in, or 0 if there is none. In a container its own is at the root.
func cgroupMemory(root, self string) uint64 {
	low := uint64(0)
	see := func(file string) {
		b, err := os.ReadFile(file) // #nosec G304 -- below /sys/fs/cgroup
		if err != nil {
			return
		}
		// "max" means none in version 2, a number close to 2^63 in version 1.
		if n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil && n > 0 && n < 1<<60 && (low == 0 || n < low) {
			low = n
		}
	}
	see(root + "/memory.max")
	see(root + "/memory/memory.limit_in_bytes")
	b, _ := os.ReadFile(self) // #nosec G304 -- /proc/self/cgroup
	for line := range strings.Lines(string(b)) {
		f := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(f) != 3 {
			continue
		}
		for dir := path.Clean("/" + f[2]); dir != "/"; dir = path.Dir(dir) {
			switch {
			case f[1] == "":
				see(root + dir + "/memory.max")
			case strings.Contains(","+f[1]+",", ",memory,"):
				see(root + "/memory" + dir + "/memory.limit_in_bytes")
			}
		}
	}
	return low
}

// openFiles returns how many descriptors a process may have open, from its file
// /proc/self/limits, or 0 if that is not there.
func openFiles(limits string) uint64 {
	b, _ := os.ReadFile(limits) // #nosec G304 -- /proc/self/limits
	for line := range strings.Lines(string(b)) {
		rest, ok := strings.CutPrefix(line, "Max open files")
		f := strings.Fields(rest)
		if !ok || len(f) == 0 {
			continue
		}
		if f[0] == "unlimited" {
			return math.MaxInt64
		}
		n, _ := strconv.ParseUint(f[0], 10, 63)
		return n
	}
	return 0
}
