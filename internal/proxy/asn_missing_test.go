package proxy

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Which network an address belongs to is in a file that does not come with Bindii.
// Without it nobody is allowlisted by the number of their network.
func TestAllowlistedNetworksWithoutData(t *testing.T) {
	prefixes := filepath.Join(t.TempDir(), "prefixes.txt")
	if err := os.WriteFile(prefixes, []byte("203.0.113.0/24 64500\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		asns  []uint32
		files []string
		data  string
		want  int
	}{
		"no data":              {[]uint32{64500}, nil, "", 1},
		"numbers in a file":    {nil, []string{"/x/partners.txt"}, "", 1},
		"with data":            {[]uint32{64500}, nil, prefixes, 0},
		"nothing is allowed":   {nil, nil, "", 0},
		"nothing is, but data": {nil, nil, prefixes, 0},
	} {
		cfg := testDefaults()
		cfg.Identity.GeoIP.ASNDB, cfg.Identity.PrefixesFile = "/x/none.mmdb", c.data
		buf := &syncBuf{}
		s, err := NewIdentityServiceWith(&cfg, slog.New(slog.NewTextHandler(buf, nil)), IdentityOptions{Secret: []byte("0123456789abcdef")})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "allowlist.asns") {
			t.Errorf("%s: warned before anything was allowed:\n%s", name, buf.String())
		}
		cfg.Allowlist.ASNs, cfg.Allowlist.ASNFiles = c.asns, c.files
		s.Apply(&cfg) // as with a reload
		if n := strings.Count(buf.String(), "allowlist.asns"); n != c.want {
			t.Errorf("%s: %d warnings after the reload, want %d:\n%s", name, n, c.want, buf.String())
		}
		_ = s.Close(t.Context())
	}
}
