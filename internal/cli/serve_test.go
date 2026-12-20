package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

func TestPeerTrusted(t *testing.T) {
	tr := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if !peerTrusted("10.1.2.3:555", tr) || peerTrusted("192.0.2.1:1", tr) || peerTrusted("garbage", tr) || peerTrusted("10.1.2.3:1", nil) {
		t.Fatal("peerTrusted")
	}
	if !peerTrusted("[::ffff:10.0.0.1]:80", tr) {
		t.Fatal("mapped address not unmapped")
	}
}

func TestProxyStripsUntrustedForwardedFor(t *testing.T) {
	var got string
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Forwarded-For")
	}))
	defer up.Close()

	c := config.Defaults()
	c.Upstream.URL = up.URL
	snap, err := config.FromConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	comps, err := buildComponents(config.NewStatic(snap), slog.New(slog.DiscardHandler), BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	h := comps[1].(*serverComponent).srv.Handler

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.10:4000"
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	_, _ = io.Copy(io.Discard, rec.Body)
	if got != "192.0.2.10" {
		t.Fatalf("untrusted XFF forwarded: %q", got)
	}
}

func writeSelfSigned(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cp, kp := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	_ = os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return cp, kp
}

func TestAdminServesTLS(t *testing.T) {
	cp, kp := writeSelfSigned(t, t.TempDir())
	c := config.Defaults()
	c.Server.AdminListen = "127.0.0.1:0"
	c.Server.Listen = "127.0.0.1:0"
	c.Admin.TLS = config.AdminTLS{CertFile: cp, KeyFile: kp}
	snap, err := config.FromConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	comps, err := buildComponents(config.NewStatic(snap), slog.New(slog.DiscardHandler), BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	admin := comps[0].(*serverComponent)
	if err := admin.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Stop(context.Background()) }()
	addr := admin.ln.Addr().String()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- self-signed test cert
	resp, err := client.Get("https://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("TLS request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil {
		t.Fatalf("status %d tls %v", resp.StatusCode, resp.TLS != nil)
	}
	plain, err := http.Get("http://" + addr + "/healthz")
	if err == nil {
		_ = plain.Body.Close()
		if plain.StatusCode == http.StatusOK {
			t.Fatal("admin answered plain HTTP")
		}
	}
}
