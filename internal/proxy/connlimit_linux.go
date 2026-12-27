package proxy

import (
	"os"
	"path"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// systemMemory returns the limit of the container or service, or the memory of
// the machine if that is less.
func systemMemory() uint64 {
	n := containerMemory()
	var i unix.Sysinfo_t
	if unix.Sysinfo(&i) == nil {
		if total := uint64(i.Totalram) * uint64(i.Unit); total > 0 && (n == 0 || total < n) { //nolint:unconvert // 32 bits on some systems
			n = total
		}
	}
	return n
}

// containerMemory returns the limit of the container or service, if it has one.
func containerMemory() uint64 { return cgroupMemory("/sys/fs/cgroup", "/proc/self/cgroup") }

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
