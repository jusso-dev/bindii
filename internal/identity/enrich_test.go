package identity

import (
	"bytes"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

func writeMMDB(t *testing.T, path, dbType string, records map[string]mmdbtype.Map) {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: dbType, IncludeReservedNetworks: true, RecordSize: 24})
	if err != nil {
		t.Fatal(err)
	}
	for cidr, rec := range records {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		if err := tree.Insert(n, rec); err != nil {
			t.Fatal(err)
		}
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tree.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func asnRec(n uint32, org string) mmdbtype.Map {
	return mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(n), "autonomous_system_organization": mmdbtype.String(org)}
}

func countryRec(iso string) mmdbtype.Map {
	return mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String(iso)}}
}

func TestEnricherLookupsAndReload(t *testing.T) {
	old := readerGrace
	readerGrace = 10 * time.Millisecond
	t.Cleanup(func() { readerGrace = old })

	dir := t.TempDir()
	asnDB := filepath.Join(dir, "asn.mmdb")
	ccDB := filepath.Join(dir, "country.mmdb")
	dcFile := filepath.Join(dir, "dc.txt")
	torFile := filepath.Join(dir, "tor.txt")
	pfxFile := filepath.Join(dir, "prefixes.txt")
	writeMMDB(t, asnDB, "GeoLite2-ASN", map[string]mmdbtype.Map{"203.0.113.0/24": asnRec(64500, "Example Cloud"), "2001:db8::/32": asnRec(64501, "Example v6")})
	writeMMDB(t, ccDB, "GeoLite2-Country", map[string]mmdbtype.Map{"203.0.113.0/24": countryRec("AU")})
	_ = os.WriteFile(dcFile, []byte("# clouds\nAS64500\n"), 0o600)
	_ = os.WriteFile(torFile, []byte("203.0.113.66\n"), 0o600)
	_ = os.WriteFile(pfxFile, []byte("203.0.112.0/23 64500\n"), 0o600)

	e := NewEnricher(EnrichOptions{ASNDB: asnDB, CountryDB: ccDB, DatacenterASNsFile: dcFile, TorExitsFile: torFile, PrefixesFile: pfxFile}, slog.New(slog.DiscardHandler))
	defer func() { _ = e.Close() }()

	n := e.Lookup(netip.MustParseAddr("203.0.113.66"))
	if n.ASN != 64500 || n.ASNOrg != "Example Cloud" || n.Country != "AU" || !n.IsDatacenter || !n.IsTorExit || n.Prefix.String() != "203.0.112.0/23" {
		t.Fatalf("lookup %+v", n)
	}
	v6 := e.Lookup(netip.MustParseAddr("2001:db8::1"))
	if v6.ASN != 64501 || v6.Prefix.String() != "2001:db8::/48" || v6.IsDatacenter {
		t.Fatalf("v6 %+v", v6)
	}
	other := e.Lookup(netip.MustParseAddr("192.0.2.1"))
	if other.ASN != 0 || other.Prefix.String() != "192.0.2.0/24" {
		t.Fatalf("unknown %+v", other)
	}

	// Change the ASN database on disk; Refresh picks it up.
	time.Sleep(10 * time.Millisecond)
	writeMMDB(t, asnDB, "GeoLite2-ASN", map[string]mmdbtype.Map{"203.0.113.0/24": asnRec(64999, "Renamed")})
	future := time.Now().Add(time.Second)
	_ = os.Chtimes(asnDB, future, future)
	e.Refresh()
	if n := e.Lookup(netip.MustParseAddr("203.0.113.66")); n.ASN != 64999 || n.IsDatacenter {
		t.Fatalf("after reload %+v", n)
	}
	time.Sleep(50 * time.Millisecond) // retired reader closed after grace

	// A corrupt replacement keeps the last good database.
	_ = os.WriteFile(asnDB, []byte("not an mmdb"), 0o600)
	future = future.Add(time.Second)
	_ = os.Chtimes(asnDB, future, future)
	e.Refresh()
	if n := e.Lookup(netip.MustParseAddr("203.0.113.66")); n.ASN != 64999 {
		t.Fatalf("corrupt reload lost data: %+v", n)
	}
}

func TestEnricherMissingFiles(t *testing.T) {
	dir := t.TempDir()
	e := NewEnricher(EnrichOptions{ASNDB: filepath.Join(dir, "missing.mmdb"), TorExitsFile: filepath.Join(dir, "missing.txt")}, slog.New(slog.DiscardHandler))
	n := e.Lookup(netip.MustParseAddr("203.0.113.1"))
	if n.ASN != 0 || n.IsTorExit || n.Prefix.String() != "203.0.113.0/24" {
		t.Fatalf("%+v", n)
	}
	// The file appears later and is loaded on refresh.
	writeMMDB(t, filepath.Join(dir, "missing.mmdb"), "GeoLite2-ASN", map[string]mmdbtype.Map{"203.0.113.0/24": asnRec(64500, "Late")})
	e.Refresh()
	if e.Lookup(netip.MustParseAddr("203.0.113.1")).ASN != 64500 {
		t.Fatal("late file not loaded")
	}
}

func TestListParsing(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.txt")
	_ = os.WriteFile(bad, []byte("AS64500\nnot-an-asn\n"), 0o600)
	if _, err := loadASNList(bad); err == nil {
		t.Fatal("bad ASN accepted")
	}
	_ = os.WriteFile(bad, []byte("1.2.3.4 # tor\n::ffff:5.6.7.8\n"), 0o600)
	m, err := loadIPList(bad)
	if err != nil || len(m) != 2 {
		t.Fatal(err, m)
	}
	if _, ok := m[netip.MustParseAddr("5.6.7.8")]; !ok {
		t.Fatal("mapped address not normalised")
	}
}

// A fresh installation has none of the files at the default paths, and must
// not greet the operator with warnings about them.
func TestOnlyConfiguredFilesAreWarnedAbout(t *testing.T) {
	var logged bytes.Buffer
	dir := t.TempDir()
	std, own := filepath.Join(dir, "default.mmdb"), filepath.Join(dir, "own.mmdb")
	NewEnricher(EnrichOptions{ASNDB: std, CountryDB: own, Optional: map[string]bool{std: true}}, slog.New(slog.NewTextHandler(&logged, nil)))
	for line := range strings.Lines(logged.String()) {
		if want := map[bool]string{true: "level=WARN", false: "level=INFO"}[strings.Contains(line, own)]; !strings.Contains(line, want) {
			t.Errorf("want %s: %s", want, line)
		}
	}
	if n := strings.Count(logged.String(), "\n"); n != 2 {
		t.Fatalf("%d lines logged:\n%s", n, logged.String())
	}
}
