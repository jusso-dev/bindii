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
	return finish(f, path, b)
}

// Publish replaces path with b for everyone to read. Whoever reads it
// meanwhile, a web server for example, gets the old content or the new. What
// cannot be replaced (a pipe, a file in a directory without write access) is
// written to.
func Publish(path string, b []byte) error {
	mode := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		if !st.Mode().IsRegular() {
			return os.WriteFile(path, b, mode) // #nosec G304 G306 -- the caller's public file
		}
		mode = st.Mode().Perm()
	}
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return os.WriteFile(path, b, mode) // #nosec G304 G306 -- the caller's public file
	}
	if err := os.Chmod(f.Name(), mode); err != nil {
		return errors.Join(err, f.Close(), os.Remove(f.Name()))
	}
	return finish(f, path, b)
}

// finish writes b to the temporary file f and moves it to path.
func finish(f *os.File, path string, b []byte) error {
	tmp := f.Name()
	_, err := f.Write(b)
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
