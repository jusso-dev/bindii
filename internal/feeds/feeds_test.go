package feeds

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

type keypair struct {
	priv ed25519.PrivateKey
	pub  PublicKey
}

func newKey(t testing.TB) keypair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keypair{priv, PublicKey{ID: KeyID(pub), Key: pub}}
}

var base = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

func manifest(feed, version string) *Manifest {
	return &Manifest{Feed: feed, Version: version, CreatedAt: base, ExpiresAt: base.Add(30 * 24 * time.Hour)}
}

// bundle builds a signed bundle.
func bundle(t testing.TB, k keypair, m *Manifest, files map[string][]byte) []byte {
	t.Helper()
	raw, err := Build(m, files, func(m *Manifest) error { return Sign(m, k.priv) })
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Pack(&buf, raw, files); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func opts(k keypair) VerifyOptions {
	return VerifyOptions{Trusted: []PublicKey{k.pub}, Limits: DefaultLimits()}
}

var v1Files = map[string][]byte{
	"indicators/ipv4.txt": []byte("# bad infra\n203.0.113.7\n198.51.100.0/24 action=tarpit reason=scanner\n"),
	"indicators/ja4.txt":  []byte("t13d1516h2_8daaf6152771_e5627efa2ab1\n"),
	"scenarios/x.yaml":    []byte("name: feed/x\n"),
	"CHANGELOG.md":        []byte("v1\n"),
}

func TestSignVerifyAndTamper(t *testing.T) {
	k := newKey(t)
	data := bundle(t, k, manifest("community", "2026.12.21.1"), v1Files)
	b, err := Open(bytes.NewReader(data), opts(k))
	if err != nil {
		t.Fatal(err)
	}
	if b.Manifest.Version != "2026.12.21.1" || len(b.Files) != 4 {
		t.Fatalf("opened: %+v", b.Manifest)
	}
	// Wrong key.
	other := newKey(t)
	if _, err := Open(bytes.NewReader(data), opts(other)); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("wrong key: %v", err)
	}
	// Revoked key.
	o := opts(k)
	o.Revoked = map[string]bool{k.pub.ID: true}
	if _, err := Open(bytes.NewReader(data), o); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("revoked key: %v", err)
	}
	// Tampered file content (manifest still lists the old hash).
	raw, _ := Build(manifest("community", "2026.12.21.1"), v1Files, func(m *Manifest) error { return Sign(m, k.priv) })
	tampered := map[string][]byte{}
	for n, v := range v1Files {
		tampered[n] = v
	}
	tampered["indicators/ipv4.txt"] = []byte("0.0.0.0/1\n")
	var buf bytes.Buffer
	_ = Pack(&buf, raw, tampered)
	if _, err := Open(bytes.NewReader(buf.Bytes()), opts(k)); err == nil || !strings.Contains(err.Error(), "ipv4.txt") {
		t.Fatalf("tampered file: %v", err)
	}
	// Tampered manifest (signature no longer verifies).
	var m Manifest
	_ = json.Unmarshal(raw, &m)
	m.ExpiresAt = m.ExpiresAt.Add(365 * 24 * time.Hour)
	mb, _ := json.Marshal(&m)
	buf.Reset()
	_ = Pack(&buf, mb, v1Files)
	if _, err := Open(bytes.NewReader(buf.Bytes()), opts(k)); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	// Unknown extra file.
	extra := map[string][]byte{"indicators/ipv4.txt": v1Files["indicators/ipv4.txt"], "scenarios/evil.yaml": []byte("x")}
	raw2, _ := Build(manifest("community", "2026.12.21.1"), map[string][]byte{"indicators/ipv4.txt": v1Files["indicators/ipv4.txt"]}, func(m *Manifest) error { return Sign(m, k.priv) })
	buf.Reset()
	_ = Pack(&buf, raw2, extra)
	if _, err := Open(bytes.NewReader(buf.Bytes()), opts(k)); err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatalf("unlisted file: %v", err)
	}
	// Disallowed path in the manifest itself.
	if _, err := Build(manifest("community", "1"), map[string][]byte{"bin/evil": []byte("x")}, nil); err == nil {
		t.Fatal("unknown path accepted by build")
	}
}

func rawTar(t *testing.T, entries []tar.Header, bodies [][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, _ := zstd.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for i, h := range entries {
		h := h
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if bodies[i] != nil {
			_, _ = tw.Write(bodies[i])
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

func TestExtractionSafety(t *testing.T) {
	lim := DefaultLimits()
	cases := map[string][]tar.Header{
		"traversal": {{Name: "../etc/passwd", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}},
		"absolute":  {{Name: "/etc/passwd", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}},
		"symlink":   {{Name: "indicators/ipv4.txt", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}},
		"hardlink":  {{Name: "indicators/ipv4.txt", Typeflag: tar.TypeLink, Linkname: "manifest.json"}},
		"device":    {{Name: "indicators/ipv4.txt", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}},
		"dotdot":    {{Name: "scenarios/../../x", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}},
	}
	for name, hs := range cases {
		bodies := make([][]byte, len(hs))
		for i, h := range hs {
			if h.Typeflag == tar.TypeReg {
				bodies[i] = []byte("x")
			}
		}
		if _, _, err := extract(bytes.NewReader(rawTar(t, hs, bodies)), lim, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Decompression bomb: a small bundle that expands beyond the limit.
	big := bytes.Repeat([]byte("A"), 2<<20)
	bomb := rawTar(t, []tar.Header{{Name: "CHANGELOG.md", Typeflag: tar.TypeReg, Size: int64(len(big)), Mode: 0o644}}, [][]byte{big})
	small := Limits{MaxBundle: 1 << 20, MaxExtracted: 1 << 20, MaxFileCount: 10, MaxEntries: 10}
	if len(bomb) > 1<<20 {
		t.Fatalf("bomb fixture too large: %d", len(bomb))
	}
	if _, _, err := extract(bytes.NewReader(bomb), small, nil); err == nil {
		t.Fatal("decompression bomb accepted")
	}
	// Too many entries.
	var hs []tar.Header
	var bodies [][]byte
	for i := 0; i < 20; i++ {
		hs = append(hs, tar.Header{Name: "d/" + strings.Repeat("a", i+1), Typeflag: tar.TypeDir, Mode: 0o755})
		bodies = append(bodies, nil)
	}
	if _, _, err := extract(bytes.NewReader(rawTar(t, hs, bodies)), small, nil); err == nil {
		t.Fatal("entry count limit not enforced")
	}
	// Oversized compressed bundle.
	if _, _, err := extract(bytes.NewReader(make([]byte, 2<<20)), small, nil); err == nil {
		t.Fatal("bundle size limit not enforced")
	}
}

func TestIndicatorParsing(t *testing.T) {
	ins, err := ParseIndicators(KindIPv4, []byte("203.0.113.7\n198.51.100.77/24 action=tarpit\n"), false)
	if err != nil || len(ins) != 2 || ins[1].Value != "198.51.100.0/24" || ins[1].Action != "tarpit" {
		t.Fatalf("ipv4: %+v %v", ins, err)
	}
	for _, bad := range []string{"10.0.0.0/8", "0.0.0.0/0", "2001:db8::1", "127.0.0.1", "not-an-ip", "203.0.113.1 action=nuke"} {
		if _, err := ParseIndicators(KindIPv4, []byte(bad+"\n"), false); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for in, ok := range map[string]bool{"192.168.0.0/16": false, "10.1.2.0/24": false, "169.254.0.0/16": false, "100.64.8.0/24": false, "10.1.2.3": true, "172.15.0.0/16": true} {
		for _, broad := range []bool{false, true} {
			if _, err := ParseIndicators(KindIPv4, []byte(in), broad); (err == nil) != (ok || broad) {
				t.Errorf("%s with allow_broad_cidrs %t: %v", in, broad, err)
			}
		}
	}
	if _, err := ParseIndicators(KindIPv6, []byte("fd00:1::/64"), false); err == nil {
		t.Error("an internal IPv6 network accepted")
	}
	if _, err := ParseIndicators(KindIPv4, []byte("10.0.0.0/8\n"), true); err != nil {
		t.Fatal("allow_broad_cidrs not honoured")
	}
	if _, err := ParseIndicators(KindIPv6, []byte("2001:db8::/16\n"), false); err == nil {
		t.Fatal("broad v6 accepted")
	}
	if _, err := ParseIndicators(KindJA4, []byte("not-a-ja4\n"), false); err == nil {
		t.Fatal("invalid JA4 accepted")
	}
	if ins, err := ParseIndicators(KindASN, []byte("AS64500\n64501\n"), false); err != nil || ins[0].Value != "64500" {
		t.Fatalf("asn: %+v %v", ins, err)
	}
}

// --- updater ---

type recSink struct {
	mu   sync.Mutex
	acts []Activation
	deac []string
}

func (r *recSink) Activate(a Activation) error {
	r.mu.Lock()
	r.acts = append(r.acts, a)
	r.mu.Unlock()
	return nil
}
func (r *recSink) Deactivate(s string) { r.mu.Lock(); r.deac = append(r.deac, s); r.mu.Unlock() }
func (r *recSink) last() Activation    { r.mu.Lock(); defer r.mu.Unlock(); return r.acts[len(r.acts)-1] }

type feedServer struct {
	mu    sync.Mutex
	files map[string][]byte
	gets  []string
	fail  map[string]int // path -> remaining 503s
	hook  func()         // runs (unlocked) before serving a bundle
}

func (f *feedServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	if h := f.hook; h != nil && strings.HasSuffix(r.URL.Path, ".bundle.tar.zst") {
		f.hook = nil
		f.mu.Unlock()
		h()
		f.mu.Lock()
	}
	defer f.mu.Unlock()
	f.gets = append(f.gets, r.URL.Path)
	if n := f.fail[strings.TrimPrefix(r.URL.Path, "/")]; n > 0 {
		f.fail[strings.TrimPrefix(r.URL.Path, "/")] = n - 1
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	b, ok := f.files[strings.TrimPrefix(r.URL.Path, "/")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	sum := sha256.Sum256(b)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(b)
}

func (f *feedServer) publish(t *testing.T, k keypair, latest string, full []byte, deltas map[string][]byte) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	ref := func(name string, b []byte) Ref {
		sum := sha256.Sum256(b)
		f.files[name] = b
		return Ref{URL: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
	}
	ix := &Index{Feed: "community", Latest: latest, Full: ref("full-"+latest+".bundle.tar.zst", full), CreatedAt: base, ExpiresAt: base.Add(7 * 24 * time.Hour)}
	for b, d := range deltas {
		ix.Deltas = append(ix.Deltas, Delta{Base: b, Ref: ref("delta-"+b+"-"+latest+".bundle.tar.zst", d)})
	}
	if err := SignIndex(ix, func(c []byte) (*Signature, error) { return SignBytes(c, k.priv), nil }); err != nil {
		t.Fatal(err)
	}
	f.files["index.json"], _ = json.Marshal(ix)
}

func newUpdater(t *testing.T, srv *httptest.Server, k keypair, staged bool) (*Updater, *recSink) {
	t.Helper()
	sink := &recSink{}
	src := Source{Name: "community", URL: srv.URL + "/index.json", Trusted: []PublicKey{k.pub}, Scenarios: true}
	u := NewUpdater(t.TempDir(), Settings{PollInterval: time.Minute, Limits: DefaultLimits(), Staged: staged, StagingPeriod: time.Hour}, []Source{src}, sink, nil)
	u.client.Transport = srv.Client().Transport
	u.now = func() time.Time { return base.Add(time.Hour) }
	return u, sink
}

func TestUpdaterFullDeltaTamperAndDowngrade(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	ctx := context.Background()

	v1 := bundle(t, k, manifest("community", "1.0.1"), v1Files)
	fs.publish(t, k, "1.0.1", v1, nil)
	if err := u.Update(ctx, "community", false); err != nil {
		t.Fatal(err)
	}
	if a := sink.last(); a.Version != "1.0.1" || a.Shadow || len(a.Indicators) != 3 || len(a.Scenarios) != 1 {
		t.Fatalf("v1 activation: %+v", a)
	}
	// ETag: nothing new, no bundle fetched.
	n := len(fs.gets)
	if err := u.Update(ctx, "community", false); err != nil {
		t.Fatal(err)
	}
	if len(fs.gets) != n+1 {
		t.Fatalf("conditional poll fetched more than the index: %v", fs.gets[n:])
	}

	// v2 as a delta from v1: add one IP, remove one, drop the scenario.
	v2Full := map[string][]byte{
		"indicators/ipv4.txt": []byte("203.0.113.7\n192.0.2.44\n"),
		"indicators/ja4.txt":  v1Files["indicators/ja4.txt"],
		"CHANGELOG.md":        []byte("v2\n"),
	}
	dm := manifest("community", "1.0.2")
	dm.BaseVersion = "1.0.1"
	dm.Removed = map[string][]string{"indicators/ipv4.txt": {"198.51.100.0/24"}, "scenarios/x.yaml": nil}
	dm.Result = Entries(normaliseAgainst(t, v1Files, v2Full, dm))
	delta := bundle(t, k, dm, map[string][]byte{"indicators/ipv4.txt": []byte("192.0.2.44\n"), "CHANGELOG.md": []byte("v2\n")})
	fullV2 := bundle(t, k, manifest("community", "1.0.2"), v2Full)
	fs.publish(t, k, "1.0.2", fullV2, map[string][]byte{"1.0.1": delta})
	if err := u.Update(ctx, "community", false); err != nil {
		t.Fatal(err)
	}
	a := sink.last()
	if a.Version != "1.0.2" || len(a.Scenarios) != 0 {
		t.Fatalf("v2 activation: %+v", a)
	}
	vals := map[string]bool{}
	for _, in := range a.Indicators {
		vals[in.Value] = true
	}
	if !vals["192.0.2.44/32"] || vals["198.51.100.0/24"] || !vals["203.0.113.7/32"] {
		t.Fatalf("delta not applied: %v", vals)
	}
	if !strings.Contains(strings.Join(fs.gets, ","), "delta-1.0.1-1.0.2") || strings.Contains(strings.Join(fs.gets, ","), "full-1.0.2") {
		t.Fatalf("delta not preferred: %v", fs.gets)
	}

	// v3 tampered: the bundle does not match the signed manifest.
	raw, _ := Build(manifest("community", "1.0.3"), v2Full, func(m *Manifest) error { return Sign(m, k.priv) })
	bad := map[string][]byte{}
	for n, v := range v2Full {
		bad[n] = v
	}
	bad["indicators/ipv4.txt"] = []byte("203.0.113.0/24\n")
	var buf bytes.Buffer
	_ = Pack(&buf, raw, bad)
	fs.publish(t, k, "1.0.3", buf.Bytes(), nil)
	if err := u.Update(ctx, "community", false); err == nil {
		t.Fatal("tampered v3 accepted")
	}
	st, _ := u.Store().LoadState("community")
	if st.Current != "1.0.2" {
		t.Fatalf("current after tampered v3: %s", st.Current)
	}

	// Downgrade to v1 is refused.
	fs.publish(t, k, "1.0.1", v1, nil)
	if err := u.Update(ctx, "community", true); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("downgrade: %v", err)
	}
	// Manual allow-downgrade permits it.
	if err := u.AllowDowngrade("community", "1.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := u.Update(ctx, "community", true); err != nil {
		t.Fatalf("allowed downgrade: %v", err)
	}
}

// normaliseAgainst returns the files ApplyDelta will produce for the
// test's delta, so the signed result matches.
func normaliseAgainst(t *testing.T, v1, _ map[string][]byte, dm *Manifest) map[string][]byte {
	t.Helper()
	b1 := &Bundle{Manifest: &Manifest{Version: dm.BaseVersion}, Files: v1}
	tmp := *dm
	tmp.Result = nil
	out, err := applyWithoutResult(b1, &Bundle{Manifest: &tmp, Files: map[string][]byte{"indicators/ipv4.txt": []byte("192.0.2.44\n"), "CHANGELOG.md": []byte("v2\n")}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDeltaBaseMismatchFallsBackToFull(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	// The index offers only a delta from a version we do not have.
	full := bundle(t, k, manifest("community", "2.0.0"), v1Files)
	dm := manifest("community", "2.0.0")
	dm.BaseVersion = "1.9.9"
	dm.Result = Entries(v1Files)
	delta := bundle(t, k, dm, map[string][]byte{"CHANGELOG.md": v1Files["CHANGELOG.md"]})
	fs.publish(t, k, "2.0.0", full, map[string][]byte{"1.9.9": delta})
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	if sink.last().Version != "2.0.0" || !strings.Contains(strings.Join(fs.gets, ","), "full-2.0.0") {
		t.Fatalf("no fallback to full: %v", fs.gets)
	}
}

func TestExpiredAndHTTPSOnly(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, _ := newUpdater(t, srv, k, false)
	m := manifest("community", "1.0.0")
	m.ExpiresAt = base.Add(time.Minute)
	fs.publish(t, k, "1.0.0", bundle(t, k, m, v1Files), nil)
	if err := u.Update(context.Background(), "community", false); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired bundle: %v", err)
	}
	plain := httptest.NewServer(fs)
	defer plain.Close()
	u2 := NewUpdater(t.TempDir(), Settings{Limits: DefaultLimits()}, []Source{{Name: "community", URL: plain.URL + "/index.json", Trusted: []PublicKey{k.pub}}}, &recSink{}, nil)
	if err := u2.Update(context.Background(), "community", false); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain HTTP: %v", err)
	}
}

func TestStagedPromotionAndRollback(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, true)
	ctx := context.Background()
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	if err := u.Update(ctx, "community", false); err != nil {
		t.Fatal(err)
	}
	if !sink.last().Shadow {
		t.Fatal("staged activation must be shadow")
	}
	u.stageOK = nil
	u.Tick() // staging period not over
	if st, _ := u.Store().LoadState("community"); st.Phase != PhaseStaged {
		t.Fatal("promoted too early")
	}
	u.now = func() time.Time { return base.Add(3 * time.Hour) }
	u.Tick()
	if st, _ := u.Store().LoadState("community"); st.Phase != PhaseActive || sink.last().Shadow {
		t.Fatalf("not promoted: %+v", st)
	}
	// v2, then roll back to v1.
	fs.publish(t, k, "1.0.1", bundle(t, k, manifest("community", "1.0.1"), map[string][]byte{"indicators/ipv4.txt": []byte("192.0.2.9\n")}), nil)
	if err := u.Update(ctx, "community", false); err != nil {
		t.Fatal(err)
	}
	prev, err := u.Rollback("community", "test spike")
	if err != nil || prev != "1.0.0" {
		t.Fatalf("rollback: %q %v", prev, err)
	}
	if a := sink.last(); a.Version != "1.0.0" || a.Shadow {
		t.Fatalf("after rollback: %+v", a)
	}
	// The rolled-back version is not activated again.
	if err := u.Update(ctx, "community", true); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("rolled-back version re-activated: %v", err)
	}
	// Restart: the current version is restored from disk.
	u2 := NewUpdater(u.Store().Root, Settings{Limits: DefaultLimits()}, []Source{{Name: "community", Trusted: []PublicKey{k.pub}, URL: srv.URL + "/index.json"}}, sink, nil)
	u2.Restore()
	if sink.last().Version != "1.0.0" {
		t.Fatal("restore did not load the current version")
	}
	// Tampering with stored files is detected on restore.
	p := filepath.Join(u.Store().Root, "community", "versions", "1.0.0", "indicators", "ipv4.txt")
	_ = os.WriteFile(p, []byte("10.0.0.0/16\n"), 0o600)
	n := len(sink.acts)
	u2.Restore()
	if len(sink.acts) != n {
		t.Fatal("tampered stored version was loaded")
	}
}

func TestOfflineDirectory(t *testing.T) {
	k := newKey(t)
	in := t.TempDir()
	sink := &recSink{}
	u := NewUpdater(t.TempDir(), Settings{Limits: DefaultLimits()}, []Source{{Name: "community", Path: in, Trusted: []PublicKey{k.pub}}}, sink, nil)
	u.now = func() time.Time { return base.Add(time.Hour) }
	_ = os.WriteFile(filepath.Join(in, "a-1.bundle.tar.zst"), bundle(t, k, manifest("community", "1.0.0"), v1Files), 0o600)
	_ = os.WriteFile(filepath.Join(in, "a-2.bundle.tar.zst"), bundle(t, k, manifest("community", "1.0.1"), v1Files), 0o600)
	other := newKey(t)
	_ = os.WriteFile(filepath.Join(in, "evil.bundle.tar.zst"), bundle(t, other, manifest("community", "9.0.0"), v1Files), 0o600)
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	if v := sink.last().Version; v != "1.0.1" {
		t.Fatalf("offline picked %s (the untrusted 9.0.0 must be ignored)", v)
	}
}

func FuzzParseManifest(f *testing.F) {
	k := newKey(f)
	raw, _ := Build(manifest("community", "1.0.0"), v1Files, func(m *Manifest) error { return Sign(m, k.priv) })
	f.Add(raw)
	f.Add([]byte(`{"schema":1}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseManifest(b)
		if err == nil {
			_ = VerifySignature(m, []PublicKey{k.pub}, nil)
		}
	})
}

func FuzzExtract(f *testing.F) {
	k := newKey(f)
	f.Add(bundle(f, k, manifest("community", "1.0.0"), v1Files))
	f.Add([]byte{0x28, 0xb5, 0x2f, 0xfd})
	lim := Limits{MaxBundle: 1 << 20, MaxExtracted: 4 << 20, MaxFileCount: 100, MaxEntries: 1000}
	f.Fuzz(func(t *testing.T, b []byte) {
		files, _, err := extract(bytes.NewReader(b), lim, nil)
		if err != nil {
			return
		}
		for n := range files {
			if !safeName(n) {
				t.Fatalf("unsafe name extracted: %q", n)
			}
		}
	})
}

func TestTransientBundleFailureIsRetried(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}, fail: map[string]int{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	fs.fail["full-1.0.0.bundle.tar.zst"] = 1
	if err := u.Update(context.Background(), "community", false); err == nil {
		t.Fatal("503 not reported")
	}
	// A normal (conditional) poll must retry, not see 304.
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	if len(sink.acts) != 1 || sink.last().Version != "1.0.0" {
		t.Fatalf("transient failure hid the update: %d activations", len(sink.acts))
	}
}

func TestDiskChangesReachLiveSink(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	ctx := context.Background()
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	_ = u.Update(ctx, "community", false)
	fs.publish(t, k, "1.0.1", bundle(t, k, manifest("community", "1.0.1"), map[string][]byte{"indicators/ipv4.txt": []byte("192.0.2.9\n")}), nil)
	_ = u.Update(ctx, "community", false)
	// A second updater (the CLI) rolls back on disk.
	cli := NewUpdater(u.Store().Root, Settings{Limits: DefaultLimits()}, []Source{{Name: "community", URL: srv.URL + "/index.json", Trusted: []PublicKey{k.pub}}}, &recSink{}, nil)
	if _, err := cli.Rollback("community", "operator"); err != nil {
		t.Fatal(err)
	}
	u.Tick()
	if v := sink.last().Version; v != "1.0.0" {
		t.Fatalf("daemon did not apply the CLI rollback: %s", v)
	}
}

func TestOfflineFallsBackPastBadNewest(t *testing.T) {
	k := newKey(t)
	in := t.TempDir()
	sink := &recSink{}
	u := NewUpdater(t.TempDir(), Settings{Limits: DefaultLimits()}, []Source{{Name: "community", Path: in, Trusted: []PublicKey{k.pub}}}, sink, nil)
	u.now = func() time.Time { return base.Add(time.Hour) }
	expired := manifest("community", "2.0.0")
	expired.ExpiresAt = base.Add(time.Minute)
	_ = os.WriteFile(filepath.Join(in, "a.bundle.tar.zst"), bundle(t, k, expired, v1Files), 0o600)
	_ = os.WriteFile(filepath.Join(in, "b.bundle.tar.zst"), bundle(t, k, manifest("community", "1.0.0"), v1Files), 0o600)
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	if v := sink.last().Version; v != "1.0.0" {
		t.Fatalf("an expired newest bundle blocked the valid one: %s", v)
	}
}

func TestManifestFirstAndUnlistedRejectedEarly(t *testing.T) {
	k := newKey(t)
	raw, _ := Build(manifest("community", "1.0.0"), map[string][]byte{"CHANGELOG.md": []byte("x")}, func(m *Manifest) error { return Sign(m, k.priv) })
	big := bytes.Repeat([]byte("A"), 4<<20)
	data := rawTar(t, []tar.Header{
		{Name: "manifest.json", Typeflag: tar.TypeReg, Size: int64(len(raw)), Mode: 0o644},
		{Name: "CHANGELOG.md", Typeflag: tar.TypeReg, Size: int64(len(big)), Mode: 0o644},
	}, [][]byte{raw, big})
	if _, err := Open(bytes.NewReader(data), opts(k)); err == nil || !strings.Contains(err.Error(), "manifest says") {
		t.Fatalf("oversized listed file read before check: %v", err)
	}
	other := newKey(t)
	if _, err := Open(bytes.NewReader(bundle(t, k, manifest("community", "1.0.0"), v1Files)), opts(other)); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("untrusted bundle content was read: %v", err)
	}
}

func TestCheckDelta(t *testing.T) {
	baseFiles := map[string][]byte{"indicators/ipv4.txt": []byte("203.0.113.7\n198.51.100.0/24\n")}
	full := map[string][]byte{"indicators/ipv4.txt": []byte("203.0.113.7\n192.0.2.44\n")}
	m := manifest("community", "1.0.1")
	m.BaseVersion = "1.0.0"
	m.Removed = map[string][]string{"indicators/ipv4.txt": {"198.51.100.7/24"}} // non-canonical form still matches
	m.Result = Entries(full)
	if err := CheckDelta("1.0.0", baseFiles, m, map[string][]byte{"indicators/ipv4.txt": []byte("192.0.2.44\n")}); err != nil {
		t.Fatalf("valid delta: %v", err)
	}
	if err := CheckDelta("1.0.0", baseFiles, m, map[string][]byte{"indicators/ipv4.txt": []byte("192.0.2.45\n")}); err == nil {
		t.Fatal("delta that does not reproduce the result accepted")
	}
}

func TestExpiredGraceDoesNotFlap(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	sink := &recSink{}
	src := Source{Name: "community", URL: srv.URL + "/index.json", Trusted: []PublicKey{k.pub}}
	u := NewUpdater(t.TempDir(), Settings{Limits: DefaultLimits(), ExpiredGrace: time.Hour}, []Source{src}, sink, nil)
	u.client = srv.Client()
	u.now = func() time.Time { return base.Add(time.Hour) }
	m := manifest("community", "1.0.0")
	m.ExpiresAt = base.Add(2 * time.Hour)
	fs.publish(t, k, "1.0.0", bundle(t, k, m, v1Files), nil)
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	u.now = func() time.Time { return base.Add(5 * time.Hour) }
	for i := 0; i < 3; i++ {
		u.Tick()
	}
	if len(sink.acts) != 1 || len(sink.deac) != 1 {
		t.Fatalf("expired feed flapped: %d activations, %d deactivations", len(sink.acts), len(sink.deac))
	}
	// A restart keeps it off.
	u2 := NewUpdater(u.Store().Root, Settings{Limits: DefaultLimits(), ExpiredGrace: time.Hour}, []Source{src}, sink, nil)
	u2.Restore()
	if len(sink.acts) != 1 {
		t.Fatal("expired feed re-activated on restart")
	}
}

func TestEarlyStagedSpikeBlocksPromotion(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, true)
	verdicts := []string{"spike", "", ""} // dirty early, clean later
	u.OnStaged(func(string, time.Time) string {
		v := verdicts[0]
		if len(verdicts) > 1 {
			verdicts = verdicts[1:]
		}
		return v
	})
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	u.Tick() // records the early spike, within the staging period
	u.now = func() time.Time { return base.Add(3 * time.Hour) }
	u.Tick() // later checks are clean, but the early spike sticks
	st, _ := u.Store().LoadState("community")
	if st.Phase == PhaseActive || st.Rejected["1.0.0"] == "" {
		t.Fatalf("early staged spike forgotten: %+v (acts %d)", st, len(sink.acts))
	}
}

func TestRollbackDuringFetchIsNotOverwritten(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, _ := newUpdater(t, srv, k, false)
	ctx := context.Background()
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	_ = u.Update(ctx, "community", false)
	fs.publish(t, k, "1.0.1", bundle(t, k, manifest("community", "1.0.1"), v1Files), nil)
	_ = u.Update(ctx, "community", false)
	// The index now offers 1.0.2; a rollback lands while it is fetched.
	fs.publish(t, k, "1.0.2", bundle(t, k, manifest("community", "1.0.2"), v1Files), nil)
	fs.mu.Lock()
	fs.hook = func() { _, _ = u.Rollback("community", "operator") }
	fs.mu.Unlock()
	if err := u.Update(ctx, "community", false); err == nil {
		t.Fatal("update raced a rollback and won")
	}
	st, _ := u.Store().LoadState("community")
	if st.Current != "1.0.0" || st.Rejected["1.0.1"] == "" {
		t.Fatalf("rollback overwritten: %+v", st)
	}
}

func TestSupersededStagedVersionIsNotARollbackTarget(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, true)
	u.OnStaged(func(string, time.Time) string { return "" })
	ctx := context.Background()
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	_ = u.Update(ctx, "community", false)
	fs.publish(t, k, "1.0.1", bundle(t, k, manifest("community", "1.0.1"), v1Files), nil)
	_ = u.Update(ctx, "community", false) // supersedes the still-staged 1.0.0
	u.OnStaged(func(string, time.Time) string { return "spike" })
	u.Tick()
	st, _ := u.Store().LoadState("community")
	if st.Current != "" {
		t.Fatalf("unjudged staged version became a rollback target: %+v", st)
	}
	for _, a := range sink.acts {
		if a.Version == "1.0.0" && !a.Shadow {
			t.Fatal("never-promoted 1.0.0 was enforced")
		}
	}
}

func TestRestoreKeepsFailedStagingVerdict(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, _ := newUpdater(t, srv, k, true)
	u.OnStaged(func(string, time.Time) string { return "spike" })
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	_ = u.Update(context.Background(), "community", false)
	// Record the failure without letting maintain roll back yet.
	st, _ := u.Store().LoadState("community")
	st.StagedFailed = "spike"
	_ = u.Store().SaveState("community", st)
	u2 := NewUpdater(u.Store().Root, Settings{Limits: DefaultLimits(), Staged: true, StagingPeriod: time.Hour}, []Source{{Name: "community", URL: srv.URL + "/index.json", Trusted: []PublicKey{k.pub}}}, &recSink{}, nil)
	u2.Restore()
	st, _ = u2.Store().LoadState("community")
	if st.StagedFailed == "" {
		t.Fatal("restart wiped a failed staging verdict")
	}
}

func TestRemovingAllIndicatorsDeletesTheFile(t *testing.T) {
	baseFiles := map[string][]byte{"indicators/ipv4.txt": []byte("203.0.113.7\n"), "CHANGELOG.md": []byte("x")}
	m := manifest("community", "1.0.1")
	m.BaseVersion = "1.0.0"
	m.Removed = map[string][]string{"indicators/ipv4.txt": {"203.0.113.7"}}
	m.Result = Entries(map[string][]byte{"CHANGELOG.md": []byte("x")})
	if err := CheckDelta("1.0.0", baseFiles, m, nil); err != nil {
		t.Fatalf("emptied indicator file should be removed: %v", err)
	}
}

func TestRevokedKeyEvictsLiveContent(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	_ = u.Update(context.Background(), "community", false)
	// Hot reload revokes the key: the live version is re-verified and
	// evicted on the next tick.
	s, srcs := u.snapshot()
	s.Revoked = map[string]bool{k.pub.ID: true}
	u.Apply(s, srcs)
	u.Tick()
	if len(sink.deac) != 1 {
		t.Fatal("content signed by a revoked key stayed live")
	}
	// Reset the phase so the restart below exercises Restore's own check.
	if st, _ := u.Store().LoadState("community"); st.Phase == PhaseEvicted {
		st.Phase = PhaseActive
		_ = u.Store().SaveState("community", st)
	}
	// A restart with the key revoked does not load it and evicts it.
	sink2 := &recSink{}
	u2 := NewUpdater(u.Store().Root, s, srcs, sink2, nil)
	u2.Restore()
	if len(sink2.acts) != 0 || len(sink2.deac) != 1 {
		t.Fatalf("restart with a revoked key: %d acts, %d deacts", len(sink2.acts), len(sink2.deac))
	}
}

func TestStagedRestoreKeepsLiveVersion(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, _ := newUpdater(t, srv, k, false)
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	_ = u.Update(context.Background(), "community", false)
	s, srcs := u.snapshot()
	s.Staged, s.StagingPeriod = true, time.Hour
	u.Apply(s, srcs)
	fs.publish(t, k, "1.0.1", bundle(t, k, manifest("community", "1.0.1"), v1Files), nil)
	_ = u.Update(context.Background(), "community", false)
	sink := &recSink{}
	u2 := NewUpdater(u.Store().Root, s, srcs, sink, nil)
	u2.Restore()
	if len(sink.acts) != 2 || sink.acts[0].Version != "1.0.0" || sink.acts[0].Shadow || sink.acts[1].Version != "1.0.1" || !sink.acts[1].Shadow {
		t.Fatalf("staged restore: %+v", sink.acts)
	}
}

func TestRemoveUnderLock(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	_ = u.Update(context.Background(), "community", false)
	u.Remove("community")
	u.Tick()
	if err := u.Update(context.Background(), "community", false); err == nil {
		t.Fatal("removed source updated")
	}
	if len(sink.acts) != 1 || len(sink.deac) != 1 {
		t.Fatalf("removed source re-activated: %d acts %d deacts", len(sink.acts), len(sink.deac))
	}
}

func TestEvictedVersionRecoversWhenResigned(t *testing.T) {
	old := newKey(t)
	fresh := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	sink := &recSink{}
	src := Source{Name: "community", URL: srv.URL + "/index.json", Trusted: []PublicKey{old.pub, fresh.pub}}
	u := NewUpdater(t.TempDir(), Settings{Limits: DefaultLimits()}, []Source{src}, sink, nil)
	u.client = srv.Client()
	u.now = func() time.Time { return base.Add(time.Hour) }
	fs.publish(t, old, "1.0.0", bundle(t, old, manifest("community", "1.0.0"), v1Files), nil)
	_ = u.Update(context.Background(), "community", false)
	s, srcs := u.snapshot()
	s.Revoked = map[string]bool{old.pub.ID: true}
	u.Apply(s, srcs)
	u.Tick()
	u.Tick() // evicted once, not re-verified and logged every tick
	if len(sink.deac) != 1 {
		t.Fatalf("eviction: %d deactivations", len(sink.deac))
	}
	if st, _ := u.Store().LoadState("community"); st.Phase != PhaseEvicted {
		t.Fatalf("phase %s", st.Phase)
	}
	// The publisher re-signs the same version with the new key.
	fs.publish(t, fresh, "1.0.0", bundle(t, fresh, manifest("community", "1.0.0"), v1Files), nil)
	if err := u.Update(context.Background(), "community", true); err != nil {
		t.Fatal(err)
	}
	if st, _ := u.Store().LoadState("community"); st.Phase != PhaseActive || len(sink.acts) != 2 {
		t.Fatalf("not recovered: %+v", st)
	}
}

func TestPolicyChangeReappliesLiveVersion(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	_ = u.Update(context.Background(), "community", false)
	s, srcs := u.snapshot()
	srcs[0].Scenarios = false
	u.Apply(s, srcs)
	u.Tick()
	if a := sink.last(); len(sink.acts) != 2 || len(a.Scenarios) != 0 {
		t.Fatalf("unsubscribing scenarios did not re-apply the live version: %d acts", len(sink.acts))
	}
}

func TestEvictedRecoversFromOfflineSameVersion(t *testing.T) {
	old, fresh := newKey(t), newKey(t)
	in := t.TempDir()
	sink := &recSink{}
	src := Source{Name: "community", Path: in, Trusted: []PublicKey{old.pub, fresh.pub}}
	u := NewUpdater(t.TempDir(), Settings{Limits: DefaultLimits()}, []Source{src}, sink, nil)
	u.now = func() time.Time { return base.Add(time.Hour) }
	_ = os.WriteFile(filepath.Join(in, "a.bundle.tar.zst"), bundle(t, old, manifest("community", "1.0.0"), v1Files), 0o600)
	_ = u.Update(context.Background(), "community", false)
	s, srcs := u.snapshot()
	s.Revoked = map[string]bool{old.pub.ID: true}
	u.Apply(s, srcs)
	u.Tick()
	_ = os.WriteFile(filepath.Join(in, "a.bundle.tar.zst"), bundle(t, fresh, manifest("community", "1.0.0"), v1Files), 0o600)
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	if st, _ := u.Store().LoadState("community"); st.Phase != PhaseActive {
		t.Fatalf("offline re-signed copy not installed: %+v", st)
	}
}

// An unchanged index (304) must not keep an evicted version off.
func TestEvictedVersionIsRefetched(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, _ := newUpdater(t, srv, k, false)
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	// The stored copy is damaged; a restart evicts it.
	p := filepath.Join(u.Store().Root, "community", "versions", "1.0.0", "indicators", "ipv4.txt")
	if err := os.WriteFile(p, []byte("damaged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, srcs := u.snapshot()
	sink := &recSink{}
	u2 := NewUpdater(u.Store().Root, s, srcs, sink, nil)
	u2.client, u2.now = srv.Client(), u.now
	u2.Restore()
	if st, _ := u2.Store().LoadState("community"); st.Phase != PhaseEvicted {
		t.Fatalf("setup: phase %q", st.Phase)
	}
	// The publisher still serves the good bundle: the next poll must install it.
	err := u2.Update(context.Background(), "community", false)
	st, _ := u2.Store().LoadState("community")
	if st.Phase != PhaseActive || len(sink.acts) != 1 {
		t.Fatalf("evicted feed not re-installed by the next poll: err=%v phase=%s activations=%d last_error=%q failing_since_zero=%v",
			err, st.Phase, len(sink.acts), st.LastError, st.FailingSince.IsZero())
	}
}

// A bundle verified before its key was revoked must not be installed after.
func TestKeyRevokedDuringFetch(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	// A hot reload revokes the signing key while the bundle is downloading.
	fs.hook = func() {
		s, srcs := u.snapshot()
		s.Revoked = map[string]bool{k.pub.ID: true}
		u.Apply(s, srcs)
	}
	err := u.Update(context.Background(), "community", false)
	u.Tick()
	u.Tick()
	if st, _ := u.Store().LoadState("community"); len(sink.acts) > 0 && len(sink.deac) == 0 {
		t.Fatalf("content signed by a revoked key is live and never evicted: update err=%v phase=%s activations=%d deactivations=%d",
			err, st.Phase, len(sink.acts), len(sink.deac))
	}
}

func TestExpiredIndexBehind304(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, _ := newUpdater(t, srv, k, false)
	fs.publish(t, k, "1.0.0", bundle(t, k, manifest("community", "1.0.0"), v1Files), nil)
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	// The index (valid 7 days) has expired and the host keeps serving it.
	u.now = func() time.Time { return base.Add(20 * 24 * time.Hour) }
	forced := u.Update(context.Background(), "community", true)
	normal := u.Update(context.Background(), "community", false)
	st, _ := u.Store().LoadState("community")
	if forced == nil {
		t.Fatal("setup: a full fetch of the expired index should be refused")
	}
	if normal == nil || st.FailingSince.IsZero() {
		t.Fatalf("expired index accepted behind a 304: err=%v last_error=%q failing_since=%v (full fetch says: %v)", normal, st.LastError, st.FailingSince, forced)
	}
}

func TestRejectedVersionIsNotARollbackTarget(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	ctx := context.Background()
	pub := func(v string) {
		t.Helper()
		fs.publish(t, k, v, bundle(t, k, manifest("community", v), v1Files), nil)
		if err := u.Update(ctx, "community", false); err != nil {
			t.Fatal(v, err)
		}
	}
	pub("1.0.0")
	pub("2.0.0")
	if err := u.AllowDowngrade("community", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	pub("1.0.0")
	if prev, err := u.Rollback("community", "1.0.0 is bad"); err != nil || prev != "2.0.0" {
		t.Fatalf("setup: %q %v", prev, err)
	}
	prev, err := u.Rollback("community", "2.0.0 is bad too")
	st, _ := u.Store().LoadState("community")
	if prev == "1.0.0" {
		t.Fatalf("rolled-back version activated again: now %s, live %s, rejected %v, err %v", prev, sink.last().Version, st.Rejected, err)
	}
}

// A key revoked while one source is being fetched must evict the content of
// the others too, although none of them changed.
func TestKeyRevokedDuringAnotherSourcesFetch(t *testing.T) {
	slow, other := newKey(t), newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, slow, false)
	s, srcs := u.snapshot()
	in := t.TempDir()
	srcs = append(srcs, Source{Name: "other", Path: in, Trusted: []PublicKey{other.pub}})
	u.Apply(s, srcs)
	var buf bytes.Buffer
	raw, err := Build(manifest("other", "1.0.0"), v1Files, func(m *Manifest) error { return Sign(m, other.priv) })
	if err != nil {
		t.Fatal(err)
	}
	if err := Pack(&buf, raw, v1Files); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(in, "1.0.0.bundle.tar.zst"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := u.Update(context.Background(), "other", false); err != nil {
		t.Fatal(err)
	}
	fs.publish(t, slow, "1.0.0", bundle(t, slow, manifest("community", "1.0.0"), v1Files), nil)
	// Run polls the sources in order, "community" first. The hot reload that
	// revokes the other source's key arrives during that download.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	revoked := make(chan struct{})
	var once sync.Once
	fs.hook = func() {
		once.Do(func() {
			s.Revoked = map[string]bool{other.pub.ID: true}
			u.Apply(s, srcs)
			close(revoked)
		})
	}
	done := make(chan struct{})
	go func() { defer close(done); u.Run(ctx) }()
	<-revoked
	evicted := func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return slices.Contains(sink.deac, "other")
	}
	for deadline := time.Now().Add(3 * time.Second); !evicted() && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	cancel()
	<-done
	u.Tick()
	u.Tick()
	if !evicted() {
		st, _ := u.Store().LoadState("other")
		t.Fatalf("content signed by a revoked key is still live: phase %s", st.Phase)
	}
}

// A source whose state cannot be read must show up as failing, and what the
// last run left loaded must not stay on without supervision.
func TestUnreadableStateIsReported(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, _ := newUpdater(t, srv, k, false)
	fs.publish(t, k, "1.0.1", bundle(t, k, manifest("community", "1.0.1"), v1Files), nil)
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(u.store.Root, "community", "state.json")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const deleted = "deleted" // not damaged, but as little is known
	for _, damaged := range []string{"", string(good[:len(good)/2]), "garbage", "{}", "null", deleted} {
		readable := damaged == "{}" || damaged == "null" || damaged == deleted
		if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		if damaged == deleted {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
		// A new process.
		var logged bytes.Buffer
		sink := &recSink{}
		u2 := NewUpdater(u.store.Root, u.settings, []Source{u.sources["community"]}, sink, slog.New(slog.NewTextHandler(&logged, nil)))
		u2.now = u.now
		u2.Restore()
		u2.Tick()
		u2.Tick()
		if len(sink.acts) != 0 || len(sink.deac) != 1 {
			t.Fatalf("%q: activated %d, deactivated %d", damaged, len(sink.acts), len(sink.deac))
		}
		st, errs := u2.ActiveSources()["community"], strings.Count(logged.String(), "level=ERROR")
		if !readable && (st.LastError == "" || !st.FailingSince.Equal(u.now()) || errs != 1) {
			t.Fatalf("%q: reported as %+v, with %d errors logged:\n%s", damaged, st, errs, logged.String())
		}
		// Restoring the file is enough.
		if err := os.WriteFile(path, good, 0o600); err != nil {
			t.Fatal(err)
		}
		u2.Tick()
		if len(sink.acts) != 1 || sink.last().Version != "1.0.1" {
			t.Fatalf("%q: not activated after the repair", damaged)
		}
		if st := u2.ActiveSources()["community"]; st.LastError != "" || st.Current != "1.0.1" {
			t.Fatalf("%q: after the repair: %+v", damaged, st)
		}
	}
}

// While a version is staged, only the one that enforced when it was staged
// may enforce. An older one must not come back because nothing is active.
func TestStagingDoesNotReviveOldVersions(t *testing.T) {
	for _, why := range []string{"expired", "tampered"} {
		k := newKey(t)
		fs := &feedServer{files: map[string][]byte{}}
		srv := httptest.NewTLSServer(fs)
		daemon, sink := newUpdater(t, srv, k, false)
		daemon.settings.ExpiredGrace = time.Hour
		now := base.Add(time.Hour)
		daemon.now = func() time.Time { return now }
		install := func(u *Updater, version string, expires time.Time) {
			t.Helper()
			m := manifest("community", version)
			m.CreatedAt, m.ExpiresAt = now.Add(-time.Minute), expires
			fs.publish(t, k, version, bundle(t, k, m, v1Files), nil)
			if err := u.Update(context.Background(), "community", true); err != nil {
				t.Fatalf("%s: %v", version, err)
			}
		}
		install(daemon, "1.0.1", now.Add(1000*time.Hour))
		install(daemon, "1.0.2", now.Add(10*time.Hour))
		if why == "expired" {
			now = now.Add(12 * time.Hour)
			daemon.Tick()
			if st, _ := daemon.store.LoadState("community"); st.Phase != PhaseExpired || st.Previous[0] != "1.0.1" {
				t.Fatalf("control: %+v", st)
			}
		}
		// The CLI stages a new version; the daemon follows the disk.
		cli := NewUpdater(daemon.store.Root, daemon.settings, []Source{daemon.sources["community"]}, &recSink{}, nil)
		cli.settings.Staged = true
		cli.client, cli.now = daemon.client, daemon.now
		install(cli, "1.0.3", now.Add(1000*time.Hour))
		if why == "tampered" {
			if st, _ := daemon.store.LoadState("community"); st.Live != "1.0.2" {
				t.Fatalf("control: %+v", st)
			}
			file := filepath.Join(daemon.store.Root, "community", "versions", "1.0.2", "indicators", "ipv4.txt")
			if err := os.WriteFile(file, []byte("192.0.2.1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		sink.mu.Lock()
		sink.acts = nil
		sink.mu.Unlock()
		daemon.Tick()
		daemon.Tick()
		for _, a := range sink.acts {
			if !a.Shadow {
				t.Errorf("%s: %s enforces while %s is staged", why, a.Version, "1.0.3")
			}
		}
		if len(sink.acts) == 0 {
			t.Errorf("%s: the staged version was not picked up", why)
		}
		srv.Close()
	}
}

// A promotion that cannot be saved must wait. Active only in this process,
// the next pass would follow the disk and undo it, again and again.
func TestPromotionWaitsUntilItCanBeSaved(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write anywhere")
	}
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	now := base.Add(time.Hour)
	u.now = func() time.Time { return now }
	for i, version := range []string{"1.0.1", "1.0.2"} {
		u.settings.Staged = i == 1
		fs.publish(t, k, version, bundle(t, k, manifest("community", version), v1Files), nil)
		if err := u.Update(context.Background(), "community", true); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS == "windows" {
		t.Skip("modes keep nobody from writing")
	}
	dir := filepath.Join(u.store.Root, "community")
	if err := os.Chmod(dir, 0o500); err != nil { // #nosec G302 -- a directory
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }() // #nosec G302 -- a directory
	now = now.Add(2 * time.Hour)
	before := len(sink.acts)
	for range 5 {
		u.Tick()
	}
	if n := len(sink.acts) - before; n != 0 {
		t.Fatalf("%d activations while the promotion cannot be saved", n)
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory
		t.Fatal(err)
	}
	u.Tick()
	if a := sink.last(); a.Version != "1.0.2" || a.Shadow {
		t.Fatalf("not promoted afterwards: %+v", a)
	}

	// The same for its expiry, which must take effect all the same.
	u.settings.ExpiredGrace = time.Hour
	now = now.Add(1000 * time.Hour)
	if err := os.Chmod(dir, 0o500); err != nil { // #nosec G302 -- a directory
		t.Fatal(err)
	}
	before = len(sink.acts)
	for range 5 {
		u.Tick()
	}
	if len(sink.acts) != before || len(sink.deac) != 1 {
		t.Fatalf("expired: activated %d times, deactivated %d times", len(sink.acts)-before, len(sink.deac))
	}
}

var feedServerOf = map[string]*feedServer{}

// frequentFeed is an updater with trials of an hour, a clock, and a function
// that publishes 1.0.n.
func frequentFeed(t *testing.T) (u *Updater, sink *recSink, now *time.Time, publish func(n int) string) {
	t.Helper()
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	t.Cleanup(srv.Close)
	u, sink = newUpdater(t, srv, k, true)
	feedServerOf[u.sources["community"].URL] = fs
	at := base.Add(time.Hour)
	u.now = func() time.Time { return at }
	return u, sink, &at, func(n int) string {
		v := fmt.Sprintf("1.0.%d", n)
		m := manifest("community", v)
		m.ExpiresAt = at.Add(24 * time.Hour)
		fs.publish(t, k, v, bundle(t, k, m, v1Files), nil)
		return v
	}
}

func poll(t *testing.T, u *Updater) SourceState {
	t.Helper()
	if err := u.Update(context.Background(), "community", false); err != nil {
		t.Fatal(err)
	}
	st, err := u.store.LoadState("community")
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (r *recSink) enforced() (versions []string) {
	for _, a := range r.acts {
		if !a.Shadow {
			versions = append(versions, a.Version)
		}
	}
	return versions
}

// A feed that publishes more often than its versions are on trial must still
// get to enforce.
func TestFrequentVersionsArePromoted(t *testing.T) {
	u, sink, now, publish := frequentFeed(t)
	for n := 1; n <= 24; n++ { // for twelve hours
		publish(n)
		for range 2 {
			if st := poll(t, u); !st.LastCheck.Equal(*now) || st.LastError != "" {
				t.Fatalf("polls stopped: %+v", st)
			}
			*now = now.Add(15 * time.Minute)
			u.Tick()
		}
	}
	if got := sink.enforced(); len(got) < 5 {
		t.Fatalf("only %v of 24 versions were enforced in twelve hours", got)
	}
	// An operator does not have to wait.
	v := publish(25)
	if err := u.Update(context.Background(), "community", true); err != nil {
		t.Fatal(err)
	}
	if st, _ := u.store.LoadState("community"); st.Current != v {
		t.Fatalf("the operator's update did not install %s: %+v", v, st)
	}
}

// A correction that is published while a bad version is on trial must keep
// it from ever enforcing.
func TestCorrectionReplacesTheVersionOnTrial(t *testing.T) {
	u, sink, now, publish := frequentFeed(t)
	bad := publish(1)
	poll(t, u)
	*now = now.Add(15 * time.Minute)
	good := publish(2)
	poll(t, u)
	for range 20 {
		*now = now.Add(15 * time.Minute)
		u.Tick()
		poll(t, u)
	}
	if got := sink.enforced(); len(got) != 1 || got[0] != good {
		t.Fatalf("enforced %v, want only %s and never %s", got, good, bad)
	}
}

// A clock that was ahead when a trial began must not keep it going until the
// time comes round again, nor let newer versions replace it until then, also
// when the daemon is restarted in between.
func TestTrialSurvivesAClockCorrection(t *testing.T) {
	for _, restart := range []bool{false, true} {
		u, sink, now, publish := frequentFeed(t)
		*now = now.Add(20 * time.Hour)
		publish(1)
		poll(t, u)
		*now = now.Add(-20 * time.Hour)
		if restart {
			u.Restore()
		}
		for n := 2; n < 20; n++ { // for nine hours
			publish(n)
			poll(t, u)
			*now = now.Add(30 * time.Minute)
			u.Tick()
		}
		if got := sink.enforced(); len(got) < 3 {
			t.Errorf("restart %v: only %v enforced", restart, got)
		}
	}
}

// A version on trial that is damaged on disk can never be promoted. The
// feed must recover with the next one.
func TestDamagedTrialDoesNotBlockTheFeed(t *testing.T) {
	u, sink, now, publish := frequentFeed(t)
	v := publish(1)
	poll(t, u)
	if err := os.RemoveAll(filepath.Join(u.store.Root, "community", "versions", v)); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(50 * time.Minute)
	for n := 2; n < 14; n++ {
		*now = now.Add(15 * time.Minute)
		u.Tick()
		if n == 2 {
			publish(n)
		}
		poll(t, u)
	}
	if got := sink.enforced(); len(got) != 1 || got[0] != "1.0.2" {
		t.Fatalf("enforced %v, want 1.0.2", got)
	}
}

// Waiting must not cost a download on every poll.
func TestWaitingVersionIsNotDownloaded(t *testing.T) {
	u, _, now, publish := frequentFeed(t)
	publish(1)
	poll(t, u)
	*now = now.Add(45 * time.Minute)
	u.Tick()
	publish(2)
	poll(t, u) // replaces it
	*now = now.Add(20 * time.Minute)
	u.Tick()
	v := publish(3)
	fs := feedServerOf[u.sources["community"].URL]
	n := len(fs.gets)
	for range 3 {
		if st := poll(t, u); st.Current != "1.0.2" || !st.LastCheck.Equal(*now) {
			t.Fatalf("%+v", st)
		}
	}
	for _, g := range fs.gets[n:] {
		if strings.Contains(g, "bundle") {
			t.Fatalf("%s was downloaded while it waits: %v", v, fs.gets[n:])
		}
	}
}

// The version that enforces and the one on trial expire on their own.
func TestExpiryBesideATrial(t *testing.T) {
	setup := func(t *testing.T, liveFor, trialFor time.Duration) (*Updater, *recSink, *time.Time) {
		u, sink, now, _ := frequentFeed(t)
		u.settings.ExpiredGrace, u.settings.StagingPeriod = time.Hour, 1000*time.Hour
		fs, k := feedServerOf[u.sources["community"].URL], newKey(t)
		src := u.sources["community"]
		src.Trusted = []PublicKey{k.pub}
		u.sources["community"] = src
		for i, d := range []time.Duration{liveFor, trialFor} {
			u.settings.Staged = i == 1
			m := manifest("community", fmt.Sprintf("1.0.%d", i+1))
			m.ExpiresAt = now.Add(d)
			fs.publish(t, k, m.Version, bundle(t, k, m, v1Files), nil)
			poll(t, u)
		}
		return u, sink, now
	}
	state := func(u *Updater) SourceState { st, _ := u.store.LoadState("community"); return st }

	t.Run("live", func(t *testing.T) {
		u, sink, now := setup(t, 10*time.Hour, 100*time.Hour)
		// As a state file from before live_expires_at was recorded.
		st := state(u)
		st.LiveExpiresAt = time.Time{}
		if err := u.store.SaveState("community", st); err != nil {
			t.Fatal(err)
		}
		u.Restore()
		*now = now.Add(12 * time.Hour)
		u.Tick()
		if st := state(u); st.Phase != PhaseStaged || st.Live != "" || len(sink.deac) == 0 || !sink.last().Shadow {
			t.Fatalf("%+v, last activation %+v", st, sink.last())
		}
	})
	t.Run("trial", func(t *testing.T) {
		u, sink, now := setup(t, 100*time.Hour, 10*time.Hour)
		*now = now.Add(12 * time.Hour)
		u.Tick()
		if st := state(u); st.Phase != PhaseActive || st.Current != "1.0.1" || st.Live != "" || len(st.Previous) != 0 {
			t.Fatalf("%+v", st)
		}
		if a := sink.last(); a.Version != "1.0.1" || a.Shadow {
			t.Fatalf("the live version was switched off: %+v", a)
		}
	})
	t.Run("during downtime", func(t *testing.T) {
		u, sink, now := setup(t, 10*time.Hour, 10*time.Hour)
		*now = now.Add(12 * time.Hour)
		n := len(sink.acts)
		u.Restore()
		if len(sink.acts) != n || state(u).Phase != PhaseExpired {
			t.Fatalf("a start activated %+v; %+v", sink.acts[n:], state(u))
		}
	})
}

// Windows lets only some accounts make symbolic links, and some volumes have
// none. The state says which version is current, so that feeds work without.
func TestFeedsWithoutSymbolicLinks(t *testing.T) {
	k := newKey(t)
	fs := &feedServer{files: map[string][]byte{}}
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()
	u, sink := newUpdater(t, srv, k, false)
	link := filepath.Join(u.store.dir("community"), "current")
	if err := os.MkdirAll(filepath.Join(link+".tmp", "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("versions/0.9.0", link); err != nil && runtime.GOOS != "windows" { // of a time when it worked
		t.Fatal(err)
	}
	for _, version := range []string{"1.0.0", "1.0.1"} {
		fs.publish(t, k, version, bundle(t, k, manifest("community", version), v1Files), nil)
		if err := u.Update(t.Context(), "community", false); err != nil {
			t.Fatal(err)
		}
		if a := sink.last(); a.Version != version {
			t.Fatalf("%s is active, want %s", a.Version, version)
		}
	}
	if prev, err := u.Rollback("community", "test"); err != nil || prev != "1.0.0" || sink.last().Version != "1.0.0" {
		t.Errorf("rollback: %q %v", prev, err)
	}
	if to, err := os.Readlink(link); err == nil {
		t.Errorf("the link still names %s", to)
	}
}
