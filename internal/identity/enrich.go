package identity

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// EnrichOptions name the optional enrichment data files. Any may be empty.
type EnrichOptions struct {
	ASNDB              string // MaxMind GeoLite2-ASN or DB-IP ASN Lite (MMDB)
	CountryDB          string // MaxMind GeoLite2-Country or DB-IP Country Lite (MMDB)
	DatacenterASNsFile string // one ASN per line, "AS" prefix optional, # comments
	TorExitsFile       string // one IP per line, # comments
	PrefixesFile       string // "CIDR ASN" per line: announced BGP prefixes
	// Optional paths are not worth a warning when nothing is there.
	Optional map[string]bool
}

// Network is the enrichment result for an address.
type Network struct {
	ASN          uint32
	ASNOrg       string
	Country      string
	Prefix       netip.Prefix
	IsDatacenter bool
	IsTorExit    bool
}

// data is one immutable generation of loaded enrichment data.
type data struct {
	asn        *maxminddb.Reader
	country    *maxminddb.Reader
	dcASNs     map[uint32]struct{}
	torExits   map[netip.Addr]struct{}
	prefixes   *prefixTable
	fileStamps map[string]stamp
}

// readerGrace is how long a replaced MMDB reader stays open so in-flight
// lookups (which take microseconds) finish before it is unmapped.
var readerGrace = 30 * time.Second

type stamp struct {
	size    int64
	modTime time.Time
}

// Enricher looks up network attributes. Lookups use in-memory databases
// and tables; there is no per-request file I/O. Files are
// reloaded when they change on disk.
type Enricher struct {
	opts   EnrichOptions
	log    *slog.Logger
	cur    atomic.Pointer[data]
	warned sync.Map // path -> struct{}, to warn once about missing files
	mu     sync.Mutex
}

// NewEnricher loads the configured files. Missing files leave the matching
// fields empty and log a warning once; they are picked up when they
// appear.
func NewEnricher(opts EnrichOptions, log *slog.Logger) *Enricher {
	if log == nil {
		log = slog.Default()
	}
	e := &Enricher{opts: opts, log: log.With("component", "identity")}
	e.cur.Store(e.load(nil))
	return e
}

// Lookup returns enrichment for ip. It is safe for concurrent use with
// Refresh.
func (e *Enricher) Lookup(ip netip.Addr) Network {
	n := Network{Prefix: DefaultPrefix(ip)}
	if !ip.IsValid() {
		return n
	}
	d := e.cur.Load()
	if d.asn != nil {
		var rec struct {
			Number uint32 `maxminddb:"autonomous_system_number"`
			Org    string `maxminddb:"autonomous_system_organization"`
		}
		if res := d.asn.Lookup(ip); res.Found() && res.Decode(&rec) == nil {
			n.ASN, n.ASNOrg = rec.Number, truncate(rec.Org, 128)
		}
	}
	if d.country != nil {
		var iso string
		if res := d.country.Lookup(ip); res.Found() {
			if res.DecodePath(&iso, "country", "iso_code") != nil || iso == "" {
				_ = res.DecodePath(&iso, "registered_country", "iso_code")
			}
		}
		n.Country = truncate(iso, 2)
	}
	if p, asn, ok := d.prefixes.lookup(ip); ok {
		n.Prefix = p
		if n.ASN == 0 {
			n.ASN = asn
		}
	}
	if n.ASN != 0 {
		_, n.IsDatacenter = d.dcASNs[n.ASN]
	}
	_, n.IsTorExit = d.torExits[ip]
	return n
}

// KnowsASNs reports whether there is data on which network an address belongs to.
func (e *Enricher) KnowsASNs() bool {
	d := e.cur.Load()
	return d.asn != nil || d.prefixes != nil && len(d.prefixes.v4)+len(d.prefixes.v6) > 0
}

// Refresh reloads any file whose size or modification time changed. A
// file that fails to load keeps its previous contents.
func (e *Enricher) Refresh() {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.cur.Load()
	if !e.changed(old) {
		return
	}
	next := e.load(old)
	e.cur.Store(next)
	// Replaced readers are closed after a grace period so in-flight
	// lookups finish first.
	var retired []*maxminddb.Reader
	if old.asn != nil && old.asn != next.asn {
		retired = append(retired, old.asn)
	}
	if old.country != nil && old.country != next.country {
		retired = append(retired, old.country)
	}
	if len(retired) > 0 {
		time.AfterFunc(readerGrace, func() {
			for _, r := range retired {
				_ = r.Close()
			}
		})
	}
}

// Run refreshes on an interval until stop is closed.
func (e *Enricher) Run(stop <-chan struct{}, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			e.Refresh()
		}
	}
}

// Close releases readers. Call it only after request handling has
// stopped.
func (e *Enricher) Close() error {
	d := e.cur.Swap(&data{prefixes: &prefixTable{}})
	var errs []error
	if d.asn != nil {
		errs = append(errs, d.asn.Close())
	}
	if d.country != nil {
		errs = append(errs, d.country.Close())
	}
	return errors.Join(errs...)
}

func (e *Enricher) paths() []string {
	return []string{e.opts.ASNDB, e.opts.CountryDB, e.opts.DatacenterASNsFile, e.opts.TorExitsFile, e.opts.PrefixesFile}
}

func (e *Enricher) changed(d *data) bool {
	for _, p := range e.paths() {
		if p == "" {
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			continue // keep the last good copy if a file disappears
		}
		old, had := d.fileStamps[p]
		if !had || st.Size() != old.size || !st.ModTime().Equal(old.modTime) {
			return true
		}
	}
	return false
}

// load builds a new generation, reusing parts of prev that did not change
// or failed to load.
func (e *Enricher) load(prev *data) *data {
	d := &data{fileStamps: map[string]stamp{}, prefixes: &prefixTable{}}
	if prev != nil {
		d.asn, d.country, d.dcASNs, d.torExits, d.prefixes = prev.asn, prev.country, prev.dcASNs, prev.torExits, prev.prefixes
		for k, v := range prev.fileStamps {
			d.fileStamps[k] = v
		}
	}
	reload := func(path string) (bool, os.FileInfo) {
		if path == "" {
			return false, nil
		}
		st, err := os.Stat(path)
		if err != nil {
			if _, done := e.warned.LoadOrStore(path, struct{}{}); !done {
				// Nobody asked for the files at the default paths.
				level := slog.LevelWarn
				if e.opts.Optional[path] && errors.Is(err, fs.ErrNotExist) {
					level = slog.LevelInfo
				}
				e.log.Log(context.Background(), level, "enrichment file not available; related fields stay empty", "path", path, "error", err.Error())
			}
			return false, nil
		}
		old, had := d.fileStamps[path]
		if had && old.size == st.Size() && old.modTime.Equal(st.ModTime()) {
			return false, nil
		}
		return true, st
	}
	mark := func(path string, st os.FileInfo) {
		d.fileStamps[path] = stamp{size: st.Size(), modTime: st.ModTime()}
		e.warned.Delete(path)
	}
	if ok, st := reload(e.opts.ASNDB); ok {
		if r, err := openMMDB(e.opts.ASNDB); err != nil {
			e.log.Error("ASN database failed to load; keeping previous", "path", e.opts.ASNDB, "error", err.Error())
		} else {
			d.asn = r
			mark(e.opts.ASNDB, st)
		}
	}
	if ok, st := reload(e.opts.CountryDB); ok {
		if r, err := openMMDB(e.opts.CountryDB); err != nil {
			e.log.Error("country database failed to load; keeping previous", "path", e.opts.CountryDB, "error", err.Error())
		} else {
			d.country = r
			mark(e.opts.CountryDB, st)
		}
	}
	if ok, st := reload(e.opts.DatacenterASNsFile); ok {
		if m, err := loadASNList(e.opts.DatacenterASNsFile); err != nil {
			e.log.Error("datacenter ASN list failed to load; keeping previous", "path", e.opts.DatacenterASNsFile, "error", err.Error())
		} else {
			d.dcASNs = m
			mark(e.opts.DatacenterASNsFile, st)
		}
	}
	if ok, st := reload(e.opts.TorExitsFile); ok {
		if m, err := loadIPList(e.opts.TorExitsFile); err != nil {
			e.log.Error("Tor exit list failed to load; keeping previous", "path", e.opts.TorExitsFile, "error", err.Error())
		} else {
			d.torExits = m
			mark(e.opts.TorExitsFile, st)
		}
	}
	if ok, st := reload(e.opts.PrefixesFile); ok {
		if t, err := loadPrefixes(e.opts.PrefixesFile); err != nil {
			e.log.Error("prefix dataset failed to load; keeping previous", "path", e.opts.PrefixesFile, "error", err.Error())
		} else {
			d.prefixes = t
			mark(e.opts.PrefixesFile, st)
		}
	}
	return d
}

// maxMMDBBytes bounds an MMDB file read into memory.
const maxMMDBBytes = 512 << 20

// openMMDB reads the database into memory rather than memory-mapping it,
// so an operator or updater rewriting the file in place cannot corrupt a
// reader that is in use. GeoLite2 and DB-IP Lite ASN and country databases
// are tens of megabytes.
func openMMDB(path string) (*maxminddb.Reader, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxMMDBBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxMMDBBytes)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return nil, err
	}
	return maxminddb.OpenBytes(b)
}

// maxListLines bounds list files.
const maxListLines = 2_000_000

func scanLines(path string, fn func(line string) error) error {
	f, err := os.Open(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(io.LimitReader(f, 256<<20))
	sc.Buffer(make([]byte, 4096), 4096)
	n := 0
	for sc.Scan() {
		n++
		if n > maxListLines {
			return fmt.Errorf("%s: more than %d lines", path, maxListLines)
		}
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if err := fn(line); err != nil {
			return fmt.Errorf("%s line %d: %w", path, n, err)
		}
	}
	return sc.Err()
}

func parseASN(s string) (uint32, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "AS"), "as")
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return 0, fmt.Errorf("invalid ASN %q", s)
	}
	return uint32(v), nil
}

func loadASNList(path string) (map[uint32]struct{}, error) {
	m := map[uint32]struct{}{}
	err := scanLines(path, func(line string) error {
		a, err := parseASN(strings.Fields(line)[0])
		if err != nil {
			return err
		}
		m[a] = struct{}{}
		return nil
	})
	return m, err
}

func loadIPList(path string) (map[netip.Addr]struct{}, error) {
	m := map[netip.Addr]struct{}{}
	err := scanLines(path, func(line string) error {
		a, err := netip.ParseAddr(strings.Fields(line)[0])
		if err != nil {
			return fmt.Errorf("invalid IP %q", line)
		}
		m[a.Unmap()] = struct{}{}
		return nil
	})
	return m, err
}

// prefixTable maps announced prefixes to ASNs with longest-prefix match.
type prefixTable struct {
	v4, v6 map[int]map[netip.Prefix]uint32 // bits -> prefix -> ASN
	bits4  []int
	bits6  []int
}

func loadPrefixes(path string) (*prefixTable, error) {
	t := &prefixTable{v4: map[int]map[netip.Prefix]uint32{}, v6: map[int]map[netip.Prefix]uint32{}}
	err := scanLines(path, func(line string) error {
		f := strings.Fields(line)
		p, err := netip.ParsePrefix(f[0])
		if err != nil {
			return fmt.Errorf("invalid prefix %q", f[0])
		}
		var asn uint32
		if len(f) > 1 {
			if asn, err = parseASN(f[1]); err != nil {
				return err
			}
		}
		p = p.Masked()
		m := t.v6
		if p.Addr().Is4() {
			m = t.v4
		}
		if m[p.Bits()] == nil {
			m[p.Bits()] = map[netip.Prefix]uint32{}
		}
		m[p.Bits()][p] = asn
		return nil
	})
	for b := range t.v4 {
		t.bits4 = append(t.bits4, b)
	}
	for b := range t.v6 {
		t.bits6 = append(t.bits6, b)
	}
	sortDesc(t.bits4)
	sortDesc(t.bits6)
	return t, err
}

func sortDesc(s []int) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] > s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func (t *prefixTable) lookup(ip netip.Addr) (netip.Prefix, uint32, bool) {
	if t == nil {
		return netip.Prefix{}, 0, false
	}
	m, bits := t.v6, t.bits6
	if ip.Is4() {
		m, bits = t.v4, t.bits4
	}
	for _, b := range bits {
		p, err := ip.Prefix(b)
		if err != nil {
			continue
		}
		if asn, ok := m[b][p]; ok {
			return p, asn, true
		}
	}
	return netip.Prefix{}, 0, false
}
