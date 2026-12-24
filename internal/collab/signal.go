// Package collab implements opt-in collaborative signal sharing: the
// signal format, the node identity, the reporting client and (in
// subpackage aggregate) the reference aggregation with anti-poisoning
// controls.
//
// Privacy is enforced by construction: a Signal has only the fields listed
// in docs/collab.md, every one of them derived from data Bindii already
// sanitises, and nothing else can be serialised. Request bodies, query
// strings, cookies, authorisation headers, raw session identifiers, user
// identifiers and full URLs have no field to go into.
package collab

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Evidence levels, strongest first.
type Evidence string

// Evidence values.
const (
	EvidenceCanaryReuse    Evidence = "canary_reuse"
	EvidenceDecoyHit       Evidence = "decoy_hit"
	EvidenceScenarioMatch  Evidence = "scenario_match"
	EvidenceScoreThreshold Evidence = "score_threshold"
)

// Strength orders evidence: canary reuse is strongest.
func (e Evidence) Strength() int {
	switch e {
	case EvidenceCanaryReuse:
		return 4
	case EvidenceDecoyHit:
		return 3
	case EvidenceScenarioMatch:
		return 2
	case EvidenceScoreThreshold:
		return 1
	}
	return 0
}

// Signal is one shared observation. These are the only fields ever sent.
type Signal struct {
	IP         string    `json:"ip"`
	ASN        uint32    `json:"asn,omitempty"`
	JA4        string    `json:"ja4,omitempty"`
	H2         string    `json:"h2,omitempty"`          // HTTP/2 fingerprint hash
	Corr       string    `json:"correlation,omitempty"` // re-salted per report epoch
	Path       string    `json:"path,omitempty"`        // normalised, no query string
	Scenario   string    `json:"scenario,omitempty"`
	Decoy      string    `json:"decoy,omitempty"`
	Evidence   Evidence  `json:"evidence"`
	Score      float64   `json:"score,omitempty"`
	ObservedAt time.Time `json:"observed_at"` // rounded to the minute
	Count      int       `json:"count"`
}

// Batch is a signed upload.
type Batch struct {
	NodeID    string    `json:"node_id"`
	BatchID   string    `json:"batch_id"`
	SentAt    time.Time `json:"sent_at"`
	Version   string    `json:"bindii_version,omitempty"`
	Signals   []Signal  `json:"signals"`
	Signature string    `json:"signature,omitempty"`
}

// Field limits.
const (
	MaxSignalsPerBatch = 5000
	// MaxSignalsPerHour is the reference service's per-node budget; the
	// client sizes batches to stay inside it.
	MaxSignalsPerHour = 5000
	maxPath           = 256
	maxName           = 128
	maxCount          = 1_000_000 // observations merged into one signal
	maxBatchID        = 64
)

var (
	ja4RE      = regexp.MustCompile(`^[tqd][0-9a-z]{2}[di][0-9]{2}[0-9]{2}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	hexRE      = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
	nameRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/@-]{0,127}$`)
	pathCharRE = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/{}-]*$`)
	// sharedPathRE is stricter for request paths: no "@", "%", "=", ";"
	// or "," (the client replaces such segments with "{x}").
	sharedPathRE = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+:/{}-]*$`)
)

// nonPublicNets are special-purpose ranges that netip's predicates do not
// cover: shared address space (carrier-grade NAT, also used by overlay
// networks), "this network", benchmarking, documentation-free reserved
// space and broadcast, and the IPv6 discard and ORCHID ranges.
var nonPublicNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:20::/28"),
	// Ranges that embed an IPv4 address, which may be a private one:
	// NAT64, 6to4, Teredo and IPv4-translated. And the old site-local range.
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("fec0::/10"),
}

func nonPublic(a netip.Addr) bool {
	for _, p := range nonPublicNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Validate checks a signal's fields and canonicalises them. Signals that
// would carry anything outside the allowlist (a query string, a fragment,
// an unrecognised fingerprint) are rejected rather than trimmed.
func (s *Signal) Validate() error {
	a, err := netip.ParseAddr(s.IP)
	if err != nil || a.Zone() != "" {
		return fmt.Errorf("invalid ip %q", s.IP)
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() || nonPublic(a) {
		return fmt.Errorf("ip %s is not a public address", a)
	}
	s.IP = a.String()
	if s.JA4 != "" && !ja4RE.MatchString(s.JA4) {
		return errors.New("invalid ja4")
	}
	if s.H2 != "" && !hexRE.MatchString(s.H2) {
		return errors.New("invalid h2 fingerprint")
	}
	if s.Corr != "" && !hexRE.MatchString(s.Corr) {
		return errors.New("invalid correlation key")
	}
	if s.Path != "" {
		if len(s.Path) > maxPath || strings.ContainsAny(s.Path, "?#") || !sharedPathRE.MatchString(s.Path) {
			return errors.New("path must be a normalised path without query string or fragment")
		}
	}
	if s.Scenario != "" && !nameRE.MatchString(s.Scenario) {
		return errors.New("invalid scenario name")
	}
	if s.Decoy != "" && (len(s.Decoy) > maxName || !pathCharRE.MatchString(s.Decoy)) {
		return errors.New("invalid decoy path")
	}
	if s.Evidence.Strength() == 0 {
		return fmt.Errorf("unknown evidence %q", s.Evidence)
	}
	if s.Score < 0 || s.Score > 100 {
		return errors.New("score must be between 0 and 100")
	}
	if s.Count < 1 || s.Count > maxCount {
		return fmt.Errorf("count must be between 1 and %d", maxCount)
	}
	if s.ObservedAt.IsZero() {
		return errors.New("observed_at is required")
	}
	s.ObservedAt = s.ObservedAt.UTC().Truncate(time.Minute)
	return nil
}

// canonical returns the signed bytes: the batch without its signature.
func (b *Batch) canonical() ([]byte, error) {
	cp := *b
	cp.Signature = ""
	cp.SentAt = cp.SentAt.UTC()
	for i := range cp.Signals {
		cp.Signals[i].ObservedAt = cp.Signals[i].ObservedAt.UTC()
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&cp); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// NodeID derives the node identifier from its public key.
func NodeID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return "n_" + hex.EncodeToString(s[:10])
}

// NewBatchID returns a random batch identifier.
func NewBatchID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "b_" + hex.EncodeToString(b)
}

// Sign signs the batch.
func (b *Batch) Sign(priv ed25519.PrivateKey) error {
	b.NodeID = NodeID(priv.Public().(ed25519.PublicKey))
	c, err := b.canonical()
	if err != nil {
		return err
	}
	b.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, c))
	return nil
}

// Verify checks the batch signature against the node's public key.
func (b *Batch) Verify(pub ed25519.PublicKey) error {
	if b.NodeID != NodeID(pub) {
		return errors.New("node id does not match the key")
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("malformed signature")
	}
	c, err := b.canonical()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, c, sig) {
		return errors.New("signature does not verify")
	}
	return nil
}

// Marshal encodes a batch for upload.
func (b *Batch) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(b)
	return buf.Bytes(), err
}

// ParseBatch decodes a batch strictly (unknown fields are rejected, so a
// batch cannot smuggle data the allowlist does not name).
func ParseBatch(data []byte) (*Batch, error) {
	if len(data) > 8<<20 {
		return nil, errors.New("batch too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b Batch
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("invalid batch: %w", err)
	}
	if dec.More() {
		return nil, errors.New("invalid batch: trailing data")
	}
	if b.BatchID == "" || len(b.BatchID) > maxBatchID {
		return nil, errors.New("invalid batch id")
	}
	if len(b.Signals) == 0 {
		return nil, errors.New("empty batch")
	}
	if len(b.Signals) > MaxSignalsPerBatch {
		return nil, errors.New("too many signals")
	}
	for i := range b.Signals {
		orig := b.Signals[i]
		if err := b.Signals[i].Validate(); err != nil {
			return nil, fmt.Errorf("signal %d: %w", i, err)
		}
		// Signals are signed in canonical form (Validate's output), so
		// the signature covers exactly the values on the wire. A signal
		// that Validate would rewrite was not signed as sent.
		if b.Signals[i].IP != orig.IP || !b.Signals[i].ObservedAt.Equal(orig.ObservedAt) {
			return nil, fmt.Errorf("signal %d: not in canonical form (unmapped address, time rounded to the minute)", i)
		}
	}
	return &b, nil
}

// Registration announces a node's public key to the community service.
// It is signed by the key it registers (proof of possession) and dated, so
// a captured registration cannot be replayed later.
type Registration struct {
	NodeID    string    `json:"node_id"`
	PublicKey string    `json:"public_key"` // base64 Ed25519 public key
	Version   string    `json:"bindii_version,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	Signature string    `json:"signature,omitempty"`
}

func (r *Registration) canonical() ([]byte, error) {
	cp := *r
	cp.Signature = ""
	cp.CreatedAt = cp.CreatedAt.UTC()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&cp); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// NewRegistration returns a signed registration for priv.
func NewRegistration(priv ed25519.PrivateKey, version string, now time.Time) (*Registration, error) {
	pub := priv.Public().(ed25519.PublicKey)
	r := &Registration{NodeID: NodeID(pub), PublicKey: base64.StdEncoding.EncodeToString(pub), Version: version,
		CreatedAt: now.UTC().Truncate(time.Second)}
	c, err := r.canonical()
	if err != nil {
		return nil, err
	}
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, c))
	return r, nil
}

// ParseRegistration decodes a registration strictly and verifies its
// signature, node id and freshness (within maxAge of now).
func ParseRegistration(data []byte, now time.Time, maxAge time.Duration) (ed25519.PublicKey, error) {
	if len(data) > 64<<10 {
		return nil, errors.New("registration too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Registration
	if err := dec.Decode(&r); err != nil || dec.More() {
		return nil, errors.New("invalid registration")
	}
	pub, err := base64.StdEncoding.DecodeString(r.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid registration public key")
	}
	if r.NodeID != NodeID(pub) {
		return nil, errors.New("registration node id does not match the key")
	}
	if d := now.Sub(r.CreatedAt); d > maxAge || d < -maxAge {
		return nil, errors.New("registration is stale or from the future")
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("malformed registration signature")
	}
	c, err := r.canonical()
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, c, sig) {
		return nil, errors.New("registration signature does not verify")
	}
	return pub, nil
}
