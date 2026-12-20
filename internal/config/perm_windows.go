//go:build windows

package config

import "io/fs"

// Windows ACLs do not map onto Unix permission bits, so no check is made.
func checkPermissions(string, fs.FileMode) ([]string, error) { return nil, nil }
