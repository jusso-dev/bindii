package proxy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Two that start together share one secret file. The one that comes second may
// find the file before the first has written into it.
func TestSecretThatIsJustBeingWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "correlation.secret")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte{7}, 32)
	done := make(chan error, 1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		done <- os.WriteFile(path, want, 0o600)
	}()
	got, err := loadOrCreateSecret(path, "")
	if werr := <-done; werr != nil {
		t.Fatal(werr)
	}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %x, %v; want the secret of the other", got, err)
	}
}
