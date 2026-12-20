package feeds

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Limits bound extraction and content (compression bomb protection).
type Limits struct {
	// MaxBundle bounds the compressed bundle.
	MaxBundle int64
	// MaxExtracted bounds the total uncompressed size.
	MaxExtracted int64
	// MaxFileCount bounds the number of archive entries.
	MaxFileCount int
	// MaxEntries bounds indicator entries across the bundle.
	MaxEntries int
}

// DefaultLimits match the configuration defaults.
func DefaultLimits() Limits {
	return Limits{MaxBundle: 50 << 20, MaxExtracted: 500 << 20, MaxFileCount: 10000, MaxEntries: 1000000}
}

// Bundle is an extracted bundle held in memory: the manifest and the
// files it lists, already verified when returned by Open.
type Bundle struct {
	Manifest *Manifest
	Files    map[string][]byte
	Raw      []byte // the manifest as stored
}

// ErrUnsafeEntry reports an archive entry that is not a plain file in the
// bundle layout.
var ErrUnsafeEntry = errors.New("unsafe archive entry")

// extract reads a .tar.zst archive into memory, refusing anything but
// regular files with clean relative names, and enforcing the limits.
//
// When check is set, manifest.json must be the first entry (bundles are
// packed that way); check verifies it (signature included) before any
// other file is read, and every following file must be listed with its
// declared size, so a bundle cannot make Bindii buffer content that its
// signed manifest does not vouch for.
func extract(r io.Reader, lim Limits, check func(raw []byte) (*Manifest, error)) (map[string][]byte, *Manifest, error) {
	lr := &io.LimitedReader{R: r, N: lim.MaxBundle + 1}
	zr, err := zstd.NewReader(lr, zstd.WithDecoderMaxMemory(uint64(min(lim.MaxExtracted, 1<<30))), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, nil, fmt.Errorf("bundle is not zstd compressed: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	files := map[string][]byte{}
	var m *Manifest
	sizes := map[string]int64{}
	var total int64
	count := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if lr.N <= 0 {
				return nil, nil, fmt.Errorf("bundle exceeds %d bytes", lim.MaxBundle)
			}
			return nil, nil, fmt.Errorf("reading bundle: %w", err)
		}
		count++
		if count > lim.MaxFileCount {
			return nil, nil, fmt.Errorf("bundle has more than %d entries", lim.MaxFileCount)
		}
		name := h.Name
		switch h.Typeflag {
		case tar.TypeDir:
			if !safeName(strings.TrimSuffix(name, "/")) {
				return nil, nil, fmt.Errorf("%w: %q", ErrUnsafeEntry, name)
			}
			continue
		case tar.TypeReg:
		default:
			// Symlinks, hard links, devices, FIFOs and anything else.
			return nil, nil, fmt.Errorf("%w: %q has type %q", ErrUnsafeEntry, name, string(rune(h.Typeflag)))
		}
		if !safeName(name) {
			return nil, nil, fmt.Errorf("%w: %q", ErrUnsafeEntry, name)
		}
		if _, dup := files[name]; dup {
			return nil, nil, fmt.Errorf("%w: duplicate %q", ErrUnsafeEntry, name)
		}
		limit := lim.MaxExtracted - total
		if check != nil {
			switch {
			case m == nil && name != "manifest.json":
				return nil, nil, errors.New("manifest.json must be the first file in the bundle")
			case m == nil:
				limit = min(limit, maxManifestBytes)
			default:
				want, listed := sizes[name]
				if !listed {
					return nil, nil, fmt.Errorf("file %q is not listed in the manifest", name)
				}
				if h.Size != want {
					return nil, nil, fmt.Errorf("file %q: size %d, manifest says %d", name, h.Size, want)
				}
			}
		}
		if h.Size < 0 || h.Size > limit {
			return nil, nil, fmt.Errorf("bundle expands beyond %d bytes", lim.MaxExtracted)
		}
		b, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if err != nil {
			return nil, nil, fmt.Errorf("reading %q: %w", name, err)
		}
		if int64(len(b)) != h.Size {
			return nil, nil, fmt.Errorf("%q: size mismatch", name)
		}
		total += h.Size
		files[name] = b
		if check != nil && m == nil {
			if m, err = check(b); err != nil {
				return nil, nil, err
			}
			for _, f := range m.Files {
				sizes[f.Path] = f.Size
			}
		}
	}
	if lr.N <= 0 {
		return nil, nil, fmt.Errorf("bundle exceeds %d bytes", lim.MaxBundle)
	}
	return files, m, nil
}

// safeName accepts clean relative paths without "..", absolute roots,
// backslashes or control characters.
func safeName(n string) bool {
	if n == "" || n == "." || strings.HasPrefix(n, "/") || strings.Contains(n, "\\") || path.Clean(n) != n {
		return false
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." || part == "" {
			return false
		}
	}
	for _, c := range n {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// VerifyOptions control bundle verification.
type VerifyOptions struct {
	Trusted []PublicKey
	Revoked map[string]bool
	Limits  Limits
	// BindiiVersion is the running version; "" or "dev" skips the
	// min_bindii_version check.
	BindiiVersion string
}

// Open extracts a bundle and verifies it before anything but the manifest
// is interpreted: the manifest signature against trusted keys, then every
// listed file's size and SHA-256, and that no unlisted files are present.
// Expiry and version policy are checked by the caller (see Policy).
func Open(r io.Reader, o VerifyOptions) (*Bundle, error) {
	files, m, err := extract(r, o.Limits, func(raw []byte) (*Manifest, error) {
		m, err := ParseManifest(raw)
		if err != nil {
			return nil, err
		}
		return m, VerifySignature(m, o.Trusted, o.Revoked)
	})
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("bundle has no manifest.json")
	}
	raw := files["manifest.json"]
	listed := map[string]bool{"manifest.json": true}
	for _, f := range m.Files {
		listed[f.Path] = true
		b, ok := files[f.Path]
		if !ok {
			return nil, fmt.Errorf("file %q is listed but missing", f.Path)
		}
		if int64(len(b)) != f.Size {
			return nil, fmt.Errorf("file %q: size %d, manifest says %d", f.Path, len(b), f.Size)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return nil, fmt.Errorf("file %q: hash mismatch", f.Path)
		}
	}
	for name := range files {
		if !listed[name] {
			return nil, fmt.Errorf("file %q is not listed in the manifest", name)
		}
	}
	if o.BindiiVersion != "" && o.BindiiVersion != "dev" && m.MinBindiiVersion != "" &&
		CompareVersions(o.BindiiVersion, m.MinBindiiVersion) < 0 {
		return nil, fmt.Errorf("bundle needs Bindii %s or later (running %s)", m.MinBindiiVersion, o.BindiiVersion)
	}
	delete(files, "manifest.json")
	return &Bundle{Manifest: m, Files: files, Raw: raw}, nil
}

// Pack writes a .tar.zst bundle with the manifest and files, in a stable
// order with fixed metadata, so identical inputs give identical bundles.
func Pack(w io.Writer, manifest []byte, files map[string][]byte) error {
	zw, err := zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedBetterCompression))
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	write := func(name string, b []byte) error {
		h := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := write("manifest.json", manifest); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := write(n, files[n]); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

// Build creates and signs a manifest for files, returning the manifest
// bytes.
func Build(m *Manifest, files map[string][]byte, sign func(*Manifest) error) ([]byte, error) {
	m.Schema = SchemaVersion
	m.Files = m.Files[:0]
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := checkBundlePath(n); err != nil {
			return nil, err
		}
		b := files[n]
		sum := sha256.Sum256(b)
		fe := FileEntry{Path: n, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
		if _, ok := indicatorFiles[n]; ok {
			fe.Entries = countEntries(b)
		}
		m.Files = append(m.Files, fe)
	}
	if sign != nil {
		if err := sign(m); err != nil {
			return nil, err
		}
	}
	var buf bytes.Buffer
	enc := newJSONEncoder(&buf)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func countEntries(b []byte) int {
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if l := strings.TrimSpace(stripComment(line)); l != "" {
			n++
		}
	}
	return n
}

func hashMatches(b []byte, want string) bool {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]) == want
}

// OpenUnsigned extracts a bundle and checks that its files match the
// manifest, without checking the signature (publishing tools re-sign).
func OpenUnsigned(r io.Reader, lim Limits) (*Bundle, error) {
	files, m, err := extract(r, lim, ParseManifest)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("bundle has no manifest.json")
	}
	raw := files["manifest.json"]
	delete(files, "manifest.json")
	listed := map[string]bool{}
	for _, f := range m.Files {
		listed[f.Path] = true
		b, ok := files[f.Path]
		if !ok || int64(len(b)) != f.Size || !hashMatches(b, f.SHA256) {
			return nil, fmt.Errorf("file %q does not match the manifest", f.Path)
		}
	}
	for n := range files {
		if !listed[n] {
			return nil, fmt.Errorf("file %q is not listed in the manifest", n)
		}
	}
	return &Bundle{Manifest: m, Files: files, Raw: raw}, nil
}

// MarshalManifest writes a manifest as stored in bundles.
func MarshalManifest(m *Manifest) ([]byte, error) {
	var buf bytes.Buffer
	if err := newJSONEncoder(&buf).Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Entries lists files as manifest entries (for a delta's Result).
func Entries(files map[string][]byte) []FileEntry {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]FileEntry, 0, len(names))
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		fe := FileEntry{Path: n, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(files[n]))}
		if _, ok := indicatorFiles[n]; ok {
			fe.Entries = countEntries(files[n])
		}
		out = append(out, fe)
	}
	return out
}

// ValidateFiles checks bundle content with the default feed policy.
func ValidateFiles(files map[string][]byte) error { return ValidateFilesBroad(files, false) }

// ValidateFilesBroad checks the layout, indicators and scenarios.
func ValidateFilesBroad(files map[string][]byte, allowBroad bool) error {
	for n := range files {
		if err := checkBundlePath(n); err != nil {
			return err
		}
	}
	_, err := validateContent(Source{AllowBroad: allowBroad}, Settings{Limits: DefaultLimits()}, &Bundle{Files: files})
	return err
}
