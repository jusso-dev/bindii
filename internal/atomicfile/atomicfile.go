// Package atomicfile replaces small state files so that a crash or a power
// cut leaves either the old content or the new, never part of it.
package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
)

// Write replaces path with b, with mode 0600, creating its directory (mode
// 0700) if needed. On any error the old file is still there.
func Write(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*") // created 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		// Without this, a power cut can leave the renamed file empty.
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
