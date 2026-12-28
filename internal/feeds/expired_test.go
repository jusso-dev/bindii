package feeds

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An expired feed goes on enforcing for as long as no new version arrives, which may
// be weeks. The state is looked at every ten seconds, and nobody reads a log with
// the same line that often.
func TestExpiredFeedWarnsNowAndThen(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	var log bytes.Buffer
	src := Source{Name: "community", URL: srv.URL + "/index.json", Trusted: []PublicKey{k.pub}}
	u := NewUpdater(t.TempDir(), Settings{Limits: DefaultLimits()}, []Source{src}, &recSink{}, slog.New(slog.NewTextHandler(&log, nil)))
	u.client = srv.Client()
	now := base.Add(time.Hour)
	u.now = func() time.Time { return now }
	m := manifest("community", "1.0.0")
	m.ExpiresAt = base.Add(2 * time.Hour)
	fs.publish(t, k, "1.0.0", bundle(t, k, m, v1Files), nil)
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	for ; now.Before(base.Add(5 * time.Hour)); now = now.Add(10 * time.Second) {
		u.Tick()
	}
	if n := strings.Count(log.String(), "feed has expired"); n < 3 || n > 4 {
		t.Errorf("%d warnings in three hours, want one an hour", n)
	}
}
