//go:build !windows

package scenario

import (
	"os"
	"path/filepath"
	"testing"
)

// mount writes files the way Kubernetes mounts a ConfigMap: links to a
// directory named after the time, which a new version replaces.
func mount(t *testing.T, dir, version string, files map[string]string) {
	t.Helper()
	real := filepath.Join(dir, "..2026_12_26_"+version)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(os.MkdirAll(real, 0o755))
	for name, text := range files {
		check(os.WriteFile(filepath.Join(real, name), []byte(text), 0o644))
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			check(os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)))
		}
	}
	data := filepath.Join(dir, "..data")
	old, _ := os.Readlink(data)
	check(os.Symlink(filepath.Base(real), data+"_tmp"))
	check(os.Rename(data+"_tmp", data))
	if old != "" {
		check(os.RemoveAll(filepath.Join(dir, old)))
	}
}

func TestBrokenConfigMapKeepsTheLastGoodScenario(t *testing.T) {
	const good = "name: local/a\ntype: trigger\nversion: 1\nfilter: 'evt.Decoy'\ndecision: {action: log}\n"
	dir := t.TempDir()
	l := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: "local"}}})
	mount(t, dir, "1", map[string]string{"a.yaml": good})
	rep := l.Load()
	if len(rep.Loaded) != 1 || len(rep.Errors) != 0 || rep.Loaded[0].Source != filepath.Join(dir, "a.yaml") {
		t.Fatalf("loaded %v from %v, errors %v", rep.Loaded, rep.Loaded[0].Source, rep.Errors)
	}
	mount(t, dir, "2", map[string]string{"a.yaml": "name: local/a\ntype: trigger\nfilter: 'evt.Decoy' 'oops'\n"})
	rep = l.Load()
	if len(rep.Loaded) != 1 || len(rep.Kept) != 1 || len(rep.Errors) != 1 {
		t.Fatalf("after a broken edit: %d loaded, kept %v, errors %v", len(rep.Loaded), rep.Kept, rep.Errors)
	}
	if !l.changed() {
		mount(t, dir, "3", map[string]string{"a.yaml": good + "description: repaired\n"})
	}
	if !l.changed() {
		t.Error("a new version of the ConfigMap goes unnoticed")
	}
}

// A link to a file elsewhere is as good as the file, but for a feed's.
func TestLinkedScenarioIsLoaded(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	writeScen(t, elsewhere, "shared.yaml", "local/shared", 1, "log")
	if err := os.Symlink(filepath.Join(elsewhere, "shared.yaml"), filepath.Join(dir, "shared.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, "missing.yaml"), filepath.Join(dir, "missing.yaml")); err != nil {
		t.Fatal(err)
	}
	for origin, want := range map[string]int{"local": 1, "feed": 0} {
		rep := NewLoader(LoaderOptions{Sources: []Source{{Dir: dir, Origin: origin}}}).Load()
		if len(rep.Loaded) != want {
			t.Errorf("%s: %d loaded, want %d", origin, len(rep.Loaded), want)
		}
		if origin == "local" && len(rep.Errors) != 1 {
			t.Errorf("the link that leads nowhere is not reported: %v", rep.Errors)
		}
	}
}
