//go:build windows

package scenario

import (
	"fmt"
	"io"
	"os"
)

// openRegular opens path and rejects anything that is not a regular file.
func openRegular(path string, _ bool) (io.ReadCloser, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.Open(path) // #nosec G304 -- operator configured scenario directory
}
