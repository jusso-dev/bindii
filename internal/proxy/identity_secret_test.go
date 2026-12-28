package proxy

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// Two that start together share one secret file. The one that comes second may
// find the file before the first has written into it.
func TestSecretThatIsJustBeingWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "correlation.secret")
	want := bytes.Repeat([]byte{7}, 32)
	if err := os.WriteFile(path, want[:8], 0o600); err != nil {
		t.Fatal(err)
	}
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

// Without a secret of its own, a process uses a random one for everything. An
// empty key would let anybody work out who is in the canary share, and which
// token a session key stands for.
func TestProcessWithoutSecretMakesOne(t *testing.T) {
	cfg := config.Defaults()
	var seen [][]byte
	for range 2 {
		s, err := NewIdentityServiceWith(&cfg, slog.New(slog.DiscardHandler), IdentityOptions{NoCreate: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close(t.Context()) }()
		seen = append(seen, s.Secret)
	}
	if len(seen[0]) < 16 || bytes.Equal(seen[0], seen[1]) {
		t.Fatalf("secrets of two processes: %x and %x; want two different ones", seen[0], seen[1])
	}
}
