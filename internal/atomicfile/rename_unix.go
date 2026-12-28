//go:build !windows

package atomicfile

import "os"

// Rename is os.Rename. See the other one for Windows.
func Rename(from, to string) error { return os.Rename(from, to) }

// RenameSoon is os.Rename as well.
func RenameSoon(from, to string) error { return os.Rename(from, to) }
