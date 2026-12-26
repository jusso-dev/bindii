package feeds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Index is the signed entry point a source publishes: the latest version
// and where to fetch it, plus available deltas.
type Index struct {
	Schema    int       `json:"schema"`
	Feed      string    `json:"feed"`
	Latest    string    `json:"latest"`
	Full      Ref       `json:"full"`
	Deltas    []Delta   `json:"deltas,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt bounds how long an index may be replayed.
	ExpiresAt time.Time  `json:"expires_at"`
	Signature *Signature `json:"signature,omitempty"`
}

// Ref points at a bundle. URL may be relative to the index.
type Ref struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Delta is a delta bundle from Base to the index's Latest.
type Delta struct {
	Base string `json:"base"`
	Ref
}

// canonical returns the signed bytes of the index.
func (ix *Index) canonical() ([]byte, error) {
	cp := *ix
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

// ParseIndex decodes and checks an index's structure and signature.
func ParseIndex(b []byte, trusted []PublicKey, revoked map[string]bool) (*Index, error) {
	if len(b) > maxManifestBytes {
		return nil, errors.New("index too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var ix Index
	if err := dec.Decode(&ix); err != nil {
		return nil, fmt.Errorf("invalid index: %w", err)
	}
	if dec.More() {
		return nil, errors.New("invalid index: trailing data")
	}
	if ix.Schema != SchemaVersion || !feedNameRE.MatchString(ix.Feed) || !versionRE.MatchString(ix.Latest) {
		return nil, errors.New("invalid index fields")
	}
	if !sha256RE.MatchString(ix.Full.SHA256) || ix.Full.URL == "" {
		return nil, errors.New("index has no valid full bundle reference")
	}
	for _, d := range ix.Deltas {
		if !versionRE.MatchString(d.Base) || !sha256RE.MatchString(d.SHA256) || d.URL == "" {
			return nil, errors.New("invalid delta reference")
		}
	}
	// The index uses the manifest signature scheme over its own canonical
	// form.
	c, err := ix.canonical()
	if err != nil {
		return nil, err
	}
	if err := verifyBytes(c, ix.Signature, trusted, revoked); err != nil {
		return nil, fmt.Errorf("index: %w", err)
	}
	return &ix, nil
}

// SignIndex signs an index.
func SignIndex(ix *Index, sign func([]byte) (*Signature, error)) error {
	ix.Schema = SchemaVersion
	c, err := ix.canonical()
	if err != nil {
		return err
	}
	ix.Signature, err = sign(c)
	return err
}

// resolveRef resolves a bundle URL against the index URL and requires
// HTTPS for remote sources. The index must not name credentials; a user and
// password that the operator gave for the feed are used for its own host.
func resolveRef(base *url.URL, ref string) (*url.URL, error) {
	u, err := url.Parse(ref)
	if err != nil {
		return nil, errors.New("invalid bundle URL in the index")
	}
	if u.User != nil || strings.ContainsAny(u.Host, "@") {
		return nil, errors.New("bundle URLs must not carry credentials")
	}
	u = base.ResolveReference(u)
	if u.Scheme != "https" {
		return nil, fmt.Errorf("the bundle is at %s, which is not https", address(u))
	}
	return u, nil
}

// address names a URL in an error. The rest of a private feed's URL may be
// what lets one read it, and errors go to logs and, as alerts, elsewhere.
func address(u *url.URL) string { return u.Scheme + "://" + u.Host }
