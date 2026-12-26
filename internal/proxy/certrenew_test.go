package proxy

import (
	"context"
	"crypto/tls"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// Certificates are renewed on disk by other programs, which do not tell
// Bindii. It must not go on with the old one until that expires.
func TestRenewedCertificateIsServed(t *testing.T) {
	dir := t.TempDir()
	c := writeCert(t, dir, "site", "old")
	m, err := NewTLSManager(config.TLS{Enabled: true, Certificates: []config.Certificate{c}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Watch(ctx, 5*time.Millisecond, quietLog())
	served := func() string {
		cert, err := m.getCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
		if err != nil {
			t.Fatal(err)
		}
		return cert.Leaf.Subject.CommonName
	}
	if got := served(); got != "old" {
		t.Fatalf("serves %q", got)
	}

	// The two files are not replaced at once. In between they do not fit.
	next := writeCert(t, t.TempDir(), "next", "new")
	move := func(from, to string) {
		b, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	move(next.CertFile, c.CertFile)
	time.Sleep(50 * time.Millisecond)
	if got := served(); got != "old" {
		t.Fatalf("serves %q with a key that does not fit", got)
	}
	move(next.KeyFile, c.KeyFile)
	waitFor(t, func() bool { return served() == "new" })

	// A file that goes missing changes nothing either.
	if err := os.Remove(c.CertFile); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := served(); got != "new" {
		t.Fatalf("serves %q", got)
	}
}

func TestServerPicksUpRenewedCertificates(t *testing.T) {
	old := certCheck
	certCheck = 10 * time.Millisecond
	t.Cleanup(func() { certCheck = old })
	up := httptest.NewServer(okHandler())
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	srv, _ := startServer(t, cfg)
	served := func() string {
		c, err := tls.Dial("tcp", srv.Addrs()[1].String(), &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- test certificates
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		return c.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	if got := served(); got != "bindii-test" {
		t.Fatalf("serves %q", got)
	}
	files := cfg.TLS.Certificates[0]
	writeCert(t, filepath.Dir(files.CertFile), strings.TrimSuffix(filepath.Base(files.CertFile), ".crt"), "renewed")
	waitFor(t, func() bool { return served() == "renewed" })
}
