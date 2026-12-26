//go:build windows

package scenario

import (
	"fmt"
	"io"
	"os"
)

// openRegular opens path and rejects anything that is not a regular file, or a
// link to one, unless links are not to be followed.
func openRegular(path string, noFollow bool) (io.ReadCloser, error) {
	stat := os.Stat
	if noFollow {
		stat = os.Lstat
	}
	st, err := stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.Open(path) // #nosec G304 -- operator configured scenario directory
}
