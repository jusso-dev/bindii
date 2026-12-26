package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func contents(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func names(t *testing.T, dir string) string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

// The files together stay within the limit, end with whole lines, and keep the
// most recent ones, in order.
func TestFileBeginsANewOneWhenFull(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "log", "x.log")
	o := FileOptions{Mode: 0o600, MaxSize: 100, MaxFiles: 3, OnError: func(err error) { t.Error(err) }}
	var f *File
	for i := range 95 { // ten lines of ten bytes in a file
		if i%7 == 0 { // restarts do not begin a new file
			if f != nil {
				_ = f.Close()
			}
			var err error
			if f, err = OpenFile(path, o); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := fmt.Fprintf(f, "line %04d\n", i); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()
	if got := names(t, filepath.Dir(path)); got != "x.log x.log.1 x.log.2 x.log.3" {
		t.Fatalf("files: %s", got)
	}
	all := contents(t, path+".3") + contents(t, path+".2") + contents(t, path+".1") + contents(t, path)
	want := ""
	for i := 60; i < 95; i++ {
		want += fmt.Sprintf("line %04d\n", i)
	}
	if all != want {
		t.Fatalf("got\n%s", all)
	}
}

// Whoever has a file from before the limit does not lose it at once, and a
// line that is longer than the limit is written all the same.
func TestFileThatIsFullAlready(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	big := strings.Repeat("old line\n", 1000)
	if err := os.WriteFile(path, []byte(big+"torn"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFile(path, FileOptions{Mode: 0o600, MaxSize: 100, MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 300) + "\n"
	for _, l := range []string{"a\n", long, "b\n"} {
		if _, err := f.Write([]byte(l)); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()
	if a, b, c := contents(t, path), contents(t, path+".1"), contents(t, path+".2"); a != "b\n" || b != long || c != "a\n" {
		t.Fatalf("%q, %.20q, %.20q", a, b, c)
	}
}

// Without a limit a file grows as before.
func TestFileWithoutALimit(t *testing.T) {
	dir := t.TempDir()
	f, err := OpenFile(filepath.Join(dir, "x.log"), FileOptions{Mode: 0o600})
	if err != nil {
		t.Fatal(err)
	}
	for range 1000 {
		_, _ = f.Write([]byte("0123456789\n"))
	}
	_ = f.Close()
	if got := names(t, dir); got != "x.log" {
		t.Fatalf("files: %s", got)
	}
}

// If no new file can be begun, lines go on into the old one, and nobody tries
// again for each of them.
func TestFileThatCannotBeRenamed(t *testing.T) {
	if os.Getuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("modes keep nobody from writing")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "x.log")
	failed := 0
	f, err := OpenFile(path, FileOptions{Mode: 0o600, MaxSize: 20, MaxFiles: 2, OnError: func(error) { failed++ }})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o500)                    // #nosec G302 -- a directory
	defer func() { _ = os.Chmod(dir, 0o700) }() // #nosec G302 -- a directory
	for range 10 {
		if _, err := f.Write([]byte("0123456789\n")); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(contents(t, path), "\n"); n != 10 || failed != 1 {
		t.Fatalf("%d of 10 lines, %d attempts", n, failed)
	}
	_ = os.Chmod(dir, 0o700) // #nosec G302 -- a directory
	f.again = time.Time{}
	_, _ = f.Write([]byte("next\n"))
	_ = f.Close()
	if contents(t, path) != "next\n" {
		t.Fatalf("no new file later: %q", contents(t, path))
	}
}

// A device or a pipe has no size, and must not be renamed.
func TestFileThatIsADevice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no such device")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "x.log")
	if err := os.Symlink("/dev/null", path); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFile(path, FileOptions{Mode: 0o600, MaxSize: 20, MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if _, err := f.Write([]byte("0123456789\n")); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()
	if got := names(t, dir); got != "x.log" {
		t.Fatalf("files: %s", got)
	}
}

// A line that a crash cut short must not take the next one with it.
func TestProcessLogAfterATornLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(path, []byte("{\"msg\":\"whole\"}\n{\"msg\":\"to"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, c, err := Setup(Options{Format: "json", File: path})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("next")
	_ = c.Close()
	got := strings.Split(strings.TrimSpace(contents(t, path)), "\n")
	if len(got) != 3 || !strings.Contains(got[2], `"msg":"next"`) || !strings.HasPrefix(got[2], "{") {
		t.Fatalf("lines: %q", got)
	}
}
