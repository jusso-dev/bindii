package cli

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
)

// Whoever tries Bindii out as an ordinary user, or on a Mac, has no /run/bindii.
// Nothing is wrong then: the command line has another way. An error would send
// them looking for one.
func TestNoAdminSocketIsNoError(t *testing.T) {
	var log bytes.Buffer
	c := &serverComponent{name: "admin-socket", srv: &http.Server{}, log: slog.New(slog.NewTextHandler(&log, nil)), optional: true, // #nosec G112 -- never serves
		listen: func(context.Context) (net.Listener, error) {
			return nil, errors.New("mkdir /run: read-only file system")
		}}
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"level=WARN", "admin.socket", "server.admin_listen", "read-only file system"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("no %q in %s", want, log.String())
		}
	}
	if c.Failed() != nil {
		t.Error("counts as failed")
	}
}
