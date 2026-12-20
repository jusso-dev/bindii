package aggregate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/collab"
	"github.com/jusso-dev/bindii/internal/feeds"
)

// Published entries round-trip through the signed feed format that
// Bindii nodes subscribe to.
func TestPublishedEntriesBecomeSignedFeed(t *testing.T) {
	a, c := setup(t)
	var nodes []node
	var ids []string
	for i := 0; i < 3; i++ {
		n := newNode(t, a, uint32(64500+i), false)
		nodes = append(nodes, n)
		ids = append(ids, n.id)
	}
	mature(a, ids...)
	for _, ip := range []string{"203.0.113.7", "2001:db8::7"} {
		for _, n := range nodes {
			_ = n.send(t, a, c, ip, collab.EvidenceDecoyHit)
		}
	}
	es := a.Publish()
	if len(es) != 2 {
		t.Fatalf("entries: %+v", es)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw, err := Bundle("community", "1.0.0", es, a.Changelog(time.Time{}), c.t, 24*time.Hour, priv)
	if err != nil {
		t.Fatal(err)
	}
	b, err := feeds.Open(bytes.NewReader(raw), feeds.VerifyOptions{Trusted: []feeds.PublicKey{{ID: feeds.KeyID(pub), Key: pub}},
		Limits: feeds.DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	v4, err := feeds.ParseIndicators(feeds.KindIPv4, b.Files["indicators/ipv4.txt"], false)
	if err != nil || len(v4) != 1 || v4[0].Value != "203.0.113.7/32" || v4[0].Action != "" {
		t.Fatalf("ipv4 indicators: %+v %v", v4, err)
	}
	v6, err := feeds.ParseIndicators(feeds.KindIPv6, b.Files["indicators/ipv6.txt"], false)
	if err != nil || len(v6) != 1 {
		t.Fatalf("ipv6 indicators: %+v %v", v6, err)
	}
	if !bytes.Contains(b.Files["CHANGELOG.md"], []byte("added 203.0.113.7")) {
		t.Fatalf("changelog: %s", b.Files["CHANGELOG.md"])
	}
	// A different key does not verify.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := feeds.Open(bytes.NewReader(raw), feeds.VerifyOptions{Trusted: []feeds.PublicKey{{ID: feeds.KeyID(other), Key: other}},
		Limits: feeds.DefaultLimits()}); err == nil {
		t.Fatal("bundle verified with the wrong key")
	}
}
