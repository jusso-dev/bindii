//go:build !windows

package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPublishKeepsWhatWasThere(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "a"), filepath.Join(dir, "current")
	if err := errors.Join(os.WriteFile(path, []byte("one"), 0o600), os.Symlink("a", link)); err != nil {
		t.Fatal(err)
	}
	gid := func() int {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return int(st.Sys().(*syscall.Stat_t).Gid)
	}
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if g != gid() && os.Chown(path, -1, g) == nil {
			break // a web server's group, say
		}
	}
	group := gid()
	if err := errors.Join(os.Chmod(path, 0o640), Publish(link, []byte("two"))); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "two" {
		t.Errorf("the link's target holds %q", got)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v, %v", st.Mode(), err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o640 || gid() != group {
		t.Errorf("mode %v, group %d, %v; want 0640 and %d", st.Mode(), gid(), err, group)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
		t.Errorf("left behind: %v, %v", entries, err)
	}
}

func TestPublishThroughALinkToNothing(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "current")
	if err := errors.Join(os.Symlink("release-1", link), Publish(link, []byte("one"))); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "release-1")); err != nil || string(got) != "one" {
		t.Errorf("the target holds %q, %v", got, err)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v, %v", st.Mode(), err)
	}
}

func TestPublishLeavesAReadOnlyFile(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may write anything")
	}
	path := filepath.Join(t.TempDir(), "a")
	if err := os.WriteFile(path, []byte("released"), 0o400); err != nil {
		t.Fatal(err)
	}
	err := Publish(path, []byte("two"))
	if got, _ := os.ReadFile(path); err == nil || string(got) != "released" {
		t.Errorf("holds %q, %v", got, err)
	}
}

// Another user's directory: the file may be written, but nothing beside it.
func TestPublishWhereNothingCanBeAdded(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may write anywhere")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "a")
	if err := errors.Join(os.WriteFile(path, []byte("one"), 0o600), os.Chmod(dir, 0o500)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if err := Publish(path, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "two" {
		t.Errorf("holds %q", got)
	}
}
