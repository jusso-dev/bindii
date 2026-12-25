package atomicfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "state.json")
	for _, want := range []string{"first", "second, longer than the first", ""} {
		if err := Write(path, []byte(want)); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("read %q, %v; want %q", got, err, want)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, %v; want 0600", st.Mode(), err)
		}
	}
	if st, err := os.Stat(filepath.Dir(path)); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %v, %v; want 0700", st.Mode(), err)
	}
}

// A failed write must leave no temporary file behind, or a daemon retrying
// every minute fills the directory with them.
func TestWriteFailureLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.MkdirAll(filepath.Join(path, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("x")); err == nil {
		t.Fatal("replaced a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("left behind: %v, %v", entries, err)
	}
}

// Subscribers fetch a feed's index while a new one is written.
func TestPublishIsNeverSeenHalfWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.json")
	first, second := bytes.Repeat([]byte("1"), 100_000), bytes.Repeat([]byte("2"), 200_000)
	if err := Publish(path, first); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 50 {
			if err := Publish(path, [][]byte{second, first}[i%2]); err != nil {
				t.Error(err)
			}
		}
	}()
	for reading := true; reading; {
		select {
		case <-done:
			reading = false
		default:
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, first) && !bytes.Equal(got, second) {
			t.Fatalf("read %d bytes, %v", len(got), err)
		}
	}
}

func TestPublishKeepsWhatWasThere(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "a"), filepath.Join(dir, "current")
	if err := Publish(path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("a new file has mode %v, %v", st.Mode(), err)
	}
	if err := errors.Join(os.Chmod(path, 0o664), os.Symlink("a", link), Publish(link, []byte("two"))); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "two" {
		t.Errorf("the link's target holds %q", got)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v, %v", st.Mode(), err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o664 {
		t.Errorf("mode %v, %v; want the one it had", st.Mode(), err)
	}
	if err := Publish(os.DevNull, []byte("x")); err != nil {
		t.Errorf("not written to a device: %v", err)
	}
	if err := Publish(filepath.Join(dir, "missing", "a"), nil); err == nil {
		t.Error("published into a directory that does not exist")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
		t.Errorf("left behind: %v, %v", entries, err)
	}
}
