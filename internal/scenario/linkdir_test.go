package scenario

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Kubernetes links the first part of a path, so a ConfigMap with an item at
// team/a.yaml has a link to a directory. Links that stay inside are
// followed, also if the scenario directory is one itself, and others are
// reported.
func TestLinkedDirectories(t *testing.T) {
	base := t.TempDir()
	mount := filepath.Join(base, "mount")
	version := filepath.Join(mount, "..2026_12_26_1")
	file := func(path, name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("name: local/"+name+"\ntype: trigger\nversion: 1\nfilter: 'evt.Decoy'\ndecision: {action: log}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, path string) {
		t.Helper()
		if err := os.Symlink(target, path); err != nil {
			t.Skip("no symbolic links:", err)
		}
	}
	file(filepath.Join(version, "team", "a.yaml"), "a")
	file(filepath.Join(version, "team", "sub", "b.yaml"), "b")
	file(filepath.Join(version, "c.yaml"), "c")
	file(filepath.Join(base, "elsewhere", "d.yaml"), "d")
	link("..2026_12_26_1", filepath.Join(mount, "..data"))
	link(filepath.Join("..data", "team"), filepath.Join(mount, "team"))
	link(filepath.Join("..data", "c.yaml"), filepath.Join(mount, "c.yaml"))
	link("..", filepath.Join(version, "team", "sub", "up")) // to a directory that it is in
	link("mount", filepath.Join(base, "scenarios"))
	for _, dir := range []string{mount, filepath.Join(base, "scenarios")} {
		rep := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: "local"}}}).Load()
		var names []string
		for _, s := range rep.Loaded {
			names = append(names, s.Name)
		}
		if !slices.Equal(names, []string{"local/a", "local/b", "local/c"}) || len(rep.Errors) > 0 {
			t.Errorf("%s: loaded %v, errors %v", filepath.Base(dir), names, rep.Errors)
		}
	}
	link(filepath.Join("..", "elsewhere"), filepath.Join(mount, "out"))
	rep := NewLoader(LoaderOptions{Sources: []Source{{Dir: mount, Origin: "local"}}}).Load()
	if len(rep.Loaded) != 3 || !strings.Contains(rep.Errors.Error(), "leads out") {
		t.Errorf("a link out of the directory: %d loaded, errors %v", len(rep.Loaded), rep.Errors)
	}
}

// A linked directory that cannot be read for a moment keeps what was loaded
// from it, like any other directory.
func TestUnreadableLinkedDirectoryKeepsScenarios(t *testing.T) {
	if os.Getuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("modes keep nobody from reading")
	}
	for _, linked := range []bool{false, true} {
		dir := t.TempDir()
		real := filepath.Join(dir, "team")
		if linked {
			real = filepath.Join(dir, "..data", "team")
		}
		if err := os.MkdirAll(real, 0o750); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(real, "a.yaml"), []byte("name: local/a\ntype: trigger\nversion: 1\nfilter: 'evt.Decoy'\ndecision: {action: log}\n"), 0o600)
		if linked {
			if err := os.Symlink(filepath.Join("..data", "team"), filepath.Join(dir, "team")); err != nil {
				t.Skip(err)
			}
		}
		l := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: "local"}}})
		if rep := l.Load(); len(rep.Loaded) != 1 {
			t.Fatalf("linked=%t: loaded %d, %v", linked, len(rep.Loaded), rep.Errors)
		}
		_ = os.Chmod(real, 0)
		rep := l.Load()
		_ = os.Chmod(real, 0o750)
		if len(rep.Loaded) != 1 || len(rep.Kept) != 1 {
			t.Errorf("linked=%t: unreadable: %d loaded, kept %v, errors %v", linked, len(rep.Loaded), rep.Kept, rep.Errors)
		}
	}
}
