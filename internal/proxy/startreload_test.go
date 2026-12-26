package proxy

import (
	"net/http/httptest"
	"testing"

	"github.com/jusso-dev/bindii/internal/config"
)

// The configuration can change between building the server and starting it,
// when nobody has subscribed yet. What can be reloaded must apply all the same,
// and what cannot must stay as the server was built.
func TestChangeWhileTheServerStarts(t *testing.T) {
	up := httptest.NewServer(okHandler())
	defer up.Close()
	cfg := deceptionConfig(t, up.URL, config.ModeShadow)
	prov := newTestProvider(t, cfg)
	srv, err := NewServer(prov, NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	next := cfg
	next.Mode = config.ModeEnforce
	next.TLS.Enabled, next.TLS.Listen = true, "127.0.0.1:0"
	next.TLS.Certificates = []config.Certificate{writeCert(t, t.TempDir(), "a", "bindii-test")}
	snap, err := config.FromConfig(next)
	if err != nil {
		t.Fatal(err)
	}
	prov.cur.Store(snap)
	if err := srv.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop(t.Context()) }()
	if n := len(srv.Addrs()); n != 1 {
		t.Errorf("%d listeners, want the one that the server was built with", n)
	}
	waitFor(t, func() bool { return srv.gate.Mode() == config.ModeEnforce })
}
