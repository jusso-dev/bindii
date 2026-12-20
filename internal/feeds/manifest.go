// Package feeds implements signed, self-updating threat intelligence and
// scenario feeds: the bundle format, publishing tools, verification,
// staged activation with rollback, and offline loading.
package feeds

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SchemaVersion is the manifest schema this build understands.
const SchemaVersion = 1

// Manifest describes a bundle. The signature covers the canonical JSON of
// the manifest without the signature field; the manifest lists the SHA-256
// of every file, so verifying it verifies the content.
type Manifest struct {
	Schema           int       `json:"schema"`
	Feed             string    `json:"feed"`
	Version          string    `json:"version"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	MinBindiiVersion string    `json:"min_bindii_version,omitempty"`
	// BaseVersion marks a delta bundle: it applies on top of this version.
	BaseVersion string      `json:"base_version,omitempty"`
	Files       []FileEntry `json:"files"`
	// Removed lists, for a delta, indicator files' removed entries
	// (path -> entries) and scenario or decoy files removed entirely
	// (path -> nil).
	Removed map[string][]string `json:"removed,omitempty"`
	// Result lists, for a delta, every file of the full target version
	// after the delta is applied. The applied result is verified against
	// it, so a delta-built version is as authenticated as a full bundle.
	Result    []FileEntry `json:"result,omitempty"`
	Signature *Signature  `json:"signature,omitempty"`
}

// FileEntry describes one file in the bundle.
type FileEntry struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Entries int    `json:"entries,omitempty"`
}

// Signature is an Ed25519 signature over the canonical manifest.
type Signature struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	Sig       string `json:"sig"`
}

// IsDelta reports whether the manifest describes a delta bundle.
func (m *Manifest) IsDelta() bool { return m.BaseVersion != "" }

// CanonicalJSON returns the bytes the signature covers: the manifest
// without its signature, serialised with sorted keys, no insignificant
// whitespace and HTML escaping disabled. Go's encoder sorts map keys and
// emits struct fields in declaration order, which is fixed by this
// package, so the output is deterministic.
func (m *Manifest) CanonicalJSON() ([]byte, error) {
	cp := *m
	cp.Signature = nil
	cp.CreatedAt, cp.ExpiresAt = cp.CreatedAt.UTC(), cp.ExpiresAt.UTC()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&cp); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// Limits on manifest fields.
const (
	maxManifestBytes = 4 << 20
	maxFiles         = 10000
)

var (
	feedNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	versionRE  = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,5}$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParseManifest decodes and validates the structure of a manifest. It
// does not check the signature.
func ParseManifest(b []byte) (*Manifest, error) {
	if len(b) > maxManifestBytes {
		return nil, errors.New("manifest too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	if dec.More() {
		return nil, errors.New("invalid manifest: trailing data")
	}
	if m.Schema != SchemaVersion {
		return nil, fmt.Errorf("unsupported manifest schema %d", m.Schema)
	}
	if !feedNameRE.MatchString(m.Feed) {
		return nil, fmt.Errorf("invalid feed name %q", m.Feed)
	}
	if !versionRE.MatchString(m.Version) {
		return nil, fmt.Errorf("invalid version %q", m.Version)
	}
	if m.BaseVersion != "" && !versionRE.MatchString(m.BaseVersion) {
		return nil, fmt.Errorf("invalid base version %q", m.BaseVersion)
	}
	if m.MinBindiiVersion != "" && !versionRE.MatchString(strings.TrimPrefix(m.MinBindiiVersion, "v")) {
		return nil, fmt.Errorf("invalid min_bindii_version %q", m.MinBindiiVersion)
	}
	if m.CreatedAt.IsZero() || !m.ExpiresAt.After(m.CreatedAt) {
		return nil, errors.New("expires_at must be after created_at")
	}
	if len(m.Files) > maxFiles {
		return nil, errors.New("too many files")
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if err := checkBundlePath(f.Path); err != nil {
			return nil, err
		}
		if seen[f.Path] {
			return nil, fmt.Errorf("duplicate file %q", f.Path)
		}
		seen[f.Path] = true
		if !sha256RE.MatchString(f.SHA256) {
			return nil, fmt.Errorf("invalid sha256 for %q", f.Path)
		}
		if f.Size < 0 {
			return nil, fmt.Errorf("invalid size for %q", f.Path)
		}
	}
	for p := range m.Removed {
		if err := checkBundlePath(p); err != nil {
			return nil, err
		}
	}
	if (len(m.Removed) > 0 || len(m.Result) > 0) && m.BaseVersion == "" {
		return nil, errors.New("removed and result entries are only allowed in delta bundles")
	}
	if m.BaseVersion != "" && len(m.Result) == 0 {
		return nil, errors.New("delta bundles must list the resulting files")
	}
	seenR := map[string]bool{}
	for _, f := range m.Result {
		if err := checkBundlePath(f.Path); err != nil || seenR[f.Path] || !sha256RE.MatchString(f.SHA256) || f.Size < 0 {
			return nil, fmt.Errorf("invalid result entry %q", f.Path)
		}
		seenR[f.Path] = true
	}
	return &m, nil
}

// Allowed bundle layout.
var (
	indicatorFiles = map[string]IndicatorKind{
		"indicators/ipv4.txt":        KindIPv4,
		"indicators/ipv6.txt":        KindIPv6,
		"indicators/asns.txt":        KindASN,
		"indicators/ja4.txt":         KindJA4,
		"indicators/correlation.txt": KindCorrelation,
	}
	pathRE = regexp.MustCompile(`^(scenarios/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.ya?ml|decoys/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.tmpl|CHANGELOG\.md)$`)
)

// checkBundlePath allows only the documented layout: the five indicator
// files, scenarios/*.yaml, decoys/*.tmpl and CHANGELOG.md. Anything else
// (absolute paths, "..", nested directories, unknown files) is rejected.
func checkBundlePath(p string) error {
	if _, ok := indicatorFiles[p]; ok || pathRE.MatchString(p) {
		return nil
	}
	return fmt.Errorf("file %q is not part of the bundle format", p)
}

// PublicKey is a trusted Ed25519 key.
type PublicKey struct {
	ID  string
	Key ed25519.PublicKey
}

// KeyID is the first 16 hex characters of the SHA-256 of the raw public
// key.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

// ParsePublicKey parses "ed25519:BASE64".
func ParsePublicKey(s string) (PublicKey, error) {
	v, ok := strings.CutPrefix(strings.TrimSpace(s), "ed25519:")
	if !ok {
		return PublicKey{}, errors.New(`public keys must be written "ed25519:BASE64"`)
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return PublicKey{}, errors.New("invalid Ed25519 public key")
	}
	pub := ed25519.PublicKey(b)
	return PublicKey{ID: KeyID(pub), Key: pub}, nil
}

// FormatPublicKey writes a key as "ed25519:BASE64".
func FormatPublicKey(pub ed25519.PublicKey) string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(pub)
}

// Sign signs the manifest with priv, replacing any signature.
func Sign(m *Manifest, priv ed25519.PrivateKey) error {
	c, err := m.CanonicalJSON()
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	m.Signature = &Signature{Algorithm: "ed25519", KeyID: KeyID(pub), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, c))}
	return nil
}

// ErrUntrustedKey reports a signature by a key that is not trusted (or
// has been revoked).
var ErrUntrustedKey = errors.New("manifest is not signed by a trusted key")

// VerifySignature checks the manifest signature against the trusted keys,
// minus revoked key IDs.
func VerifySignature(m *Manifest, trusted []PublicKey, revoked map[string]bool) error {
	c, err := m.CanonicalJSON()
	if err != nil {
		return err
	}
	return verifyBytes(c, m.Signature, trusted, revoked)
}

func verifyBytes(c []byte, s *Signature, trusted []PublicKey, revoked map[string]bool) error {
	if s == nil || s.Algorithm != "ed25519" {
		return errors.New("not signed with ed25519")
	}
	if revoked[s.KeyID] {
		return fmt.Errorf("%w: key %s is revoked", ErrUntrustedKey, s.KeyID)
	}
	sig, err := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("malformed signature")
	}
	for _, k := range trusted {
		if k.ID == s.KeyID && !revoked[k.ID] {
			if ed25519.Verify(k.Key, c, sig) {
				return nil
			}
			return errors.New("signature does not verify")
		}
	}
	return fmt.Errorf("%w (key %s)", ErrUntrustedKey, s.KeyID)
}

// SignBytes signs arbitrary canonical bytes (used for the index).
func SignBytes(c []byte, priv ed25519.PrivateKey) *Signature {
	pub := priv.Public().(ed25519.PublicKey)
	return &Signature{Algorithm: "ed25519", KeyID: KeyID(pub), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, c))}
}

// CompareVersions compares dotted numeric versions: -1, 0 or 1.
func CompareVersions(a, b string) int {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y uint64
		if i < len(pa) {
			x, _ = strconv.ParseUint(pa[i], 10, 64)
		}
		if i < len(pb) {
			y, _ = strconv.ParseUint(pb[i], 10, 64)
		}
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
	}
	return 0
}
