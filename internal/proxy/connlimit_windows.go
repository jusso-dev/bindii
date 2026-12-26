package proxy

// fileLimit is unknown: Windows has no such limit for sockets.
func fileLimit() uint64 { return 0 }
