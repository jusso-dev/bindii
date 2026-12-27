package proxy

import "golang.org/x/sys/unix"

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
