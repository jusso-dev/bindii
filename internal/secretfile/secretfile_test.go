package secretfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix modes")
	}
	p := filepath.Join(t.TempDir(), "key")
	for _, mode := range []os.FileMode{0o600, 0o400, 0o440, 0o640} {
		_ = os.Remove(p)
		if err := os.WriteFile(p, []byte(" secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if s, err := Read(p); err != nil || s != "secret" {
			t.Errorf("%#o: %q %v", mode, s, err)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != mode {
			t.Errorf("reading changed the mode from %#o to %#o", mode, fi.Mode().Perm())
		}
	}
	if err := os.WriteFile(p, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(p); err == nil {
		t.Error("empty secret accepted")
	}
	if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil { // #nosec G302 -- the case under test
		t.Fatal(err)
	}
	if _, err := Read(p); err == nil {
		t.Error("a file everyone can read was accepted")
	}
	if err := Tighten(p); err != nil {
		t.Errorf("our own file not tightened: %v", err)
	}
	if os.Geteuid() != 0 && Tighten("/etc/hosts") == nil {
		t.Error("someone else's world-readable file accepted")
	}
}
