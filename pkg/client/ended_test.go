package client_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// Bindii ends every stream after a while. Nobody should be told that it is
// unreachable then.
func TestEndOfAStreamIsNoTrouble(t *testing.T) {
	f := &flaky{hold: 10 * time.Millisecond}
	srv := httptest.NewServer(f)
	defer srv.Close()
	var log bytes.Buffer // read after Run has returned
	c, err := client.New(client.Options{URL: srv.URL, Key: "k", Handler: client.NewMatcher(), Resync: time.Hour, Log: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	c.Run(ctx)
	if f.mu.Lock(); len(f.streams) < 2 {
		t.Errorf("%d streams, want another one after the first", len(f.streams))
	}
	f.mu.Unlock()
	if strings.Contains(log.String(), "unreachable") {
		t.Errorf("a warning for each stream that ends:\n%s", log.String())
	}
}
