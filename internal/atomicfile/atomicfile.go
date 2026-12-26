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

// Publish writes b to path as os.WriteFile does, for others to read. If there
// is a file already, whoever reads it meanwhile, a web server for example, gets
// the old content or the new, and it keeps its owner, group and mode. Where that
// is not possible the file is written in place.
func Publish(path string, b []byte) error {
	inPlace := func() error { return os.WriteFile(path, b, 0o644) } // #nosec G304 G306 -- the caller's public file
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return inPlace() // nothing to replace, or a pipe
	}
	// Whoever may not write the file may not replace it either.
	f, err := os.OpenFile(path, os.O_WRONLY, 0) // #nosec G304 -- the caller's public file
	if err != nil {
		return err
	}
	_ = f.Close()
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return inPlace()
	}
	f, err = os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".*")
	if err != nil {
		return inPlace()
	}
	if err := errors.Join(sameOwner(f, st), os.Chmod(f.Name(), st.Mode().Perm())); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return inPlace()
	}
	if err := finish(f, target, b); err != nil {
		return inPlace() // the old file is still there
	}
	return nil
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
