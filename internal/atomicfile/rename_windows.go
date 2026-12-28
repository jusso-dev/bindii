package atomicfile

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// errSharingViolation is ERROR_SHARING_VIOLATION, which package syscall lacks.
const errSharingViolation = syscall.Errno(32)

// Rename is os.Rename, but has patience with whoever has the file open for a
// moment: a virus scanner, a backup, or somebody who reads the old one. Windows
// does not replace a file meanwhile.
func Rename(from, to string) error { return rename(from, to, time.Second) }

// RenameSoon is Rename for where somebody waits: it gives up after 35 milliseconds.
func RenameSoon(from, to string) error { return rename(from, to, 20*time.Millisecond) }

func rename(from, to string, longest time.Duration) error {
	for wait := 5 * time.Millisecond; ; wait *= 2 {
		err := os.Rename(from, to)
		if err == nil || wait > longest || !errors.Is(err, syscall.ERROR_ACCESS_DENIED) && !errors.Is(err, errSharingViolation) {
			return err
		}
		time.Sleep(wait)
	}
}
