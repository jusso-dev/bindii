package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/atomicfile"
)

// File is a log file. Each write has to be one or more whole lines.
//
// It can be rotated from outside: somebody renames it, then calls Reopen. Or
// it begins a new file itself when the one in use is full, which is the only
// way on Windows, where nobody can rename a file that is open.
type File struct {
	path string
	o    FileOptions

	mu   sync.Mutex
	f    *os.File // nil if it could not be opened again
	size int64    // -1 if it is not a file that can be full, but a pipe or a device
	// torn is set if the file ends within a line: after a crash, or a write
	// that a full disk cut short. What is appended next has to begin a new
	// line, or both are lost.
	torn  bool
	again time.Time // when to try again to begin a new file
}

// FileOptions configure a log file.
type FileOptions struct {
	Mode os.FileMode // of new files
	// MaxSize is how many bytes a file may have before a new one is begun; 0
	// means that this never happens. MaxFiles is how many full ones are kept
	// besides the one in use: the most recent is called path.1.
	MaxSize  int64
	MaxFiles int
	// OnError is told when a new file cannot be begun. The old one stays in
	// use, and another attempt follows after a while.
	OnError func(error)
}

// rotateAgain is how long a file that cannot be renamed is left alone. On
// Windows, that is while a virus scanner or a backup reads it.
const rotateAgain = 10 * time.Second

// OpenFile opens a log file to append to it.
func OpenFile(path string, o FileOptions) (*File, error) {
	if o.MaxFiles < 1 {
		o.MaxFiles = 1
	}
	l := &File{path: path, o: o}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

// open replaces the open file by the one at the path.
func (l *File) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, l.o.Mode) // #nosec G304 -- operator supplied path
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	size := int64(-1)
	if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
		size = st.Size()
	}
	if l.f != nil {
		_ = l.f.Close()
	}
	l.f, l.size, l.torn = f, size, EndsMidLine(l.path)
	return nil
}

// Reopen opens the file at the path again, after it was renamed. If that
// fails, the one that is open stays in use.
func (l *File) Reopen() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open()
}

func (l *File) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.o.MaxSize > 0 && l.size > 0 && l.size+int64(len(b)) > l.o.MaxSize {
		if now := time.Now(); !now.Before(l.again) {
			if err := l.rotate(); err != nil {
				l.again = now.Add(rotateAgain)
				if l.o.OnError != nil {
					l.o.OnError(err)
				}
			}
		}
	}
	if l.f == nil {
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	if l.torn {
		if _, err := l.f.Write([]byte{'\n'}); err != nil {
			return 0, err
		}
		l.torn = false
	}
	n, err := l.f.Write(b)
	l.torn = n > 0 && n < len(b)
	if l.size >= 0 {
		l.size += int64(n)
	}
	return n, err
}

// rotate begins a new file. If that fails, the one that is full stays in use,
// and no old one is lost: they move only when there is a new one.
func (l *File) rotate() error {
	if err := l.shelve(); err != nil { // the last one, if that failed
		return err
	}
	var before os.FileInfo
	if l.f != nil {
		before, _ = l.f.Stat()
		if runtime.GOOS == "windows" { // nobody can rename an open file there
			_ = l.f.Close()
			l.f = nil
		}
	}
	renamed := atomicfile.RenameSoon(l.path, l.old(0))
	if err := l.open(); err != nil {
		if renamed == nil {
			_ = atomicfile.RenameSoon(l.old(0), l.path)
		}
		return err
	}
	if renamed != nil {
		return renamed
	}
	if before != nil { // whoever may read the log may read the next one
		_ = l.f.Chmod(before.Mode().Perm())
		_ = atomicfile.SameOwner(l.f, before)
	}
	return l.shelve()
}

// shelve gives the file that was in use, path.0 for now, the name path.1. Those
// that are there move up to the first name that is free. Only if none is, the
// oldest goes.
func (l *File) shelve() error {
	there := func(i int) bool { _, err := os.Lstat(l.old(i)); return err == nil }
	if st, err := os.Lstat(l.old(0)); err != nil || !st.Mode().IsRegular() {
		return nil
	}
	free := 1
	for free < l.o.MaxFiles && there(free) {
		free++
	}
	for i := free - 1; i >= 0; i-- {
		if err := atomicfile.RenameSoon(l.old(i), l.old(i+1)); err != nil {
			return err
		}
	}
	return nil
}

// old returns the name of the full file before the i-th last.
func (l *File) old(i int) string { return l.path + "." + strconv.Itoa(i) }

// Close closes the file.
func (l *File) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	return l.f.Close()
}

// EndsMidLine reports whether a file of lines ends within one: a full disk or
// a crash cut it short.
func EndsMidLine(path string) bool {
	f, err := os.Open(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return false
	}
	var last [1]byte
	_, err = f.ReadAt(last[:], st.Size()-1)
	return err == nil && last[0] != '\n'
}
