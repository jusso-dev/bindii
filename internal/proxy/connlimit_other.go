//go:build !linux

package proxy

// systemMemory is unknown. Set server.max_connections if it matters.
func systemMemory() uint64 { return 0 }
