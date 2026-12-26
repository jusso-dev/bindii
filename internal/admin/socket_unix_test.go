//go:build !windows

package admin

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSocketDirectoryModeIgnoresUmask(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "bdu-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(base) }()
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	dir := filepath.Join(base, "run")
	ln, err := ListenSocket(context.Background(), filepath.Join(dir, "a.sock"), fmt.Sprint(os.Getgid()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o750 {
		t.Fatalf("socket directory mode %v under umask 077", info.Mode().Perm())
	}
}
