package proxy

import (
	"testing"

	"github.com/jusso-dev/bindii/internal/config"
)

// The allowlist can be asked for while a reload replaces it. Run with -race.
func TestAllowListDuringReload(t *testing.T) {
	cfg := testDefaults()
	_, g, _ := gateEngine(t, cfg, false)
	b := &AdminBackend{s: &Server{gate: g, prov: newTestProvider(t, cfg)}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 200 {
			c := cfg
			c.Allowlist = config.Allowlist{ASNs: []uint32{uint32(i + 1), uint32(i + 1)}}
			g.Reload(&c)
		}
	}()
	for reading := true; reading; {
		select {
		case <-done:
			reading = false
		default:
		}
		if l := b.AllowList(); len(l.ASNs) == 2 && l.ASNs[0] != l.ASNs[1] {
			t.Fatalf("parts of two allowlists: %v", l.ASNs)
		}
	}
}
