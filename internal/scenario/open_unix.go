//go:build !windows

package scenario

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// openRegular opens path without blocking on FIFOs (O_NONBLOCK) and, for
// feed directories, without following a symlink swapped in after the
// directory walk (O_NOFOLLOW). Anything that is not a regular file is
// rejected.
func openRegular(path string, noFollow bool) (io.ReadCloser, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if noFollow {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0) // #nosec G304 -- operator configured scenario directory
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}
