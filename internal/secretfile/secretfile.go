// Package secretfile reads files that hold a credential.
package secretfile

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

// Tighten makes the file at path mode 0600 when group or others can access
// it. When it cannot (a read-only mount, or a file someone else owns), a
// file that only its group can read is accepted: that is how a Kubernetes
// Secret mounted with fsGroup and a systemd credential look (0440). One
// that others can read is refused.
func Tighten(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	perm := fi.Mode().Perm()
	if runtime.GOOS == "windows" || perm&0o077 == 0 {
		return nil
	}
	if err := os.Chmod(path, 0o600); err != nil && perm&0o007 != 0 {
		return fmt.Errorf("%s is readable by others (mode %#o) and cannot be tightened: %w", path, perm, err)
	}
	return nil
}

// Read returns the trimmed content of a credential file. One that others can
// read is refused, because someone may have read it already. One that its
// group can read is accepted as it is: see Tighten for where that is normal.
func Read(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if perm := fi.Mode().Perm(); runtime.GOOS != "windows" && perm&0o007 != 0 {
		return "", fmt.Errorf("%s is readable by others (mode %#o); replace the credential and chmod 600 the file", path, perm)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator configured path
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return s, nil
}
