//go:build !windows

package config

import (
	"fmt"
	"io/fs"
)

func checkPermissions(path string, mode fs.FileMode) ([]string, error) {
	perm := mode.Perm()
	if perm&0o002 != 0 {
		return nil, fmt.Errorf("config %s is world-writable (mode %04o); run chmod o-w on it", path, perm)
	}
	if perm&0o020 != 0 {
		return []string{fmt.Sprintf("config %s is group-writable (mode %04o)", path, perm)}, nil
	}
	return nil, nil
}
