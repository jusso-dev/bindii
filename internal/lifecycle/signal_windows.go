//go:build windows

package lifecycle

import "os"

// Windows has no SIGHUP; reloads rely on the file watcher.
func notifyHUP(chan<- os.Signal) {}
