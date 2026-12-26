package atomicfile

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWrite(t *testing.T) {
	path, modes := filepath.Join(t.TempDir(), "new", "state.json"), runtime.GOOS != "windows"
	for _, want := range []string{"first", "second, longer than the first", ""} {
		if err := Write(path, []byte(want)); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("read %q, %v; want %q", got, err, want)
		}
		if st, err := os.Stat(path); err != nil || modes && st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, %v; want 0600", st.Mode(), err)
		}
	}
	if st, err := os.Stat(filepath.Dir(path)); err != nil || modes && st.Mode().Perm() != 0o700 {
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
		if err != nil && runtime.GOOS == "windows" {
			continue // nobody may open it while it is replaced
		}
		if err != nil || !bytes.Equal(got, first) && !bytes.Equal(got, second) {
			t.Fatalf("read %d bytes, %v", len(got), err)
		}
	}
}

func TestPublishIntoAPlaceWithoutAFile(t *testing.T) {
	dir := t.TempDir()
	if err := Publish(os.DevNull, []byte("x")); err != nil {
		t.Errorf("not written to a device: %v", err)
	}
	if err := Publish(filepath.Join(dir, "missing", "a"), nil); err == nil {
		t.Error("published into a directory that does not exist")
	}
	if err := Publish(filepath.Join(dir, "a"), []byte("one")); err != nil {
		t.Error(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("left behind: %v, %v", entries, err)
	}
}
