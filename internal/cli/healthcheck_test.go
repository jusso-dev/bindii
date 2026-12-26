//go:build !windows

package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHealthcheck(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	}))
	defer healthy.Close()
	sick := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "draining", http.StatusServiceUnavailable)
	}))
	defer sick.Close()

	if code, out, errOut := run("healthcheck", "--url", healthy.URL+"/healthz"); code != 0 || strings.TrimSpace(out) != "ok" {
		t.Fatalf("healthy: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := run("healthcheck", "--url", sick.URL+"/healthz"); code != ExitFailure || !strings.Contains(errOut, "503") {
		t.Fatalf("unhealthy: %d %q", code, errOut)
	}
	// Nothing listening: unreachable.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	if code, _, _ := run("healthcheck", "--url", "http://"+addr+"/healthz", "--timeout", "500ms"); code != ExitUnreachable {
		t.Fatalf("unreachable: %d", code)
	}
	if code, _, _ := run("healthcheck", "--url", "ftp://x"); code != ExitValidation {
		t.Fatalf("bad url: %d", code)
	}

	// Without --url it uses server.admin_listen.
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(healthy.URL, "http://"))
	dir := t.TempDir()
	cfg := filepath.Join(dir, "bindii.yaml")
	if err := os.WriteFile(cfg, []byte("upstream:\n  url: http://127.0.0.1:1\nserver:\n  admin_listen: \"127.0.0.1:"+port+"\"\nstate:\n  data_dir: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := run("--config", cfg, "-o", "json", "healthcheck"); code != 0 || !strings.Contains(out, `"url": "http://127.0.0.1:`+port+`/healthz"`) {
		t.Fatalf("from config: %d %q %q", code, out, errOut)
	}
}

// Under admin TLS with a wildcard listener, the healthcheck connects to
// loopback but verifies the certificate against its own DNS name, so a
// certificate issued for the admin host (no loopback SAN) still passes.
func TestHealthcheckTLSWildcard(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeHostCert(t, dir, "bindii-admin.example.com")
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) }), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if got := certServerName(certPath); got != "bindii-admin.example.com" {
		t.Fatalf("server name %q", got)
	}
	cfg := filepath.Join(dir, "bindii.yaml")
	_ = os.WriteFile(cfg, []byte("upstream:\n  url: http://127.0.0.1:1\nserver:\n  admin_listen: \"0.0.0.0:"+port+"\"\nadmin:\n  allow_remote: true\n  tls:\n    cert_file: "+certPath+"\n    key_file: "+keyPath+"\nstate:\n  data_dir: "+dir+"\n"), 0o600)
	if code, out, errOut := run("--config", cfg, "healthcheck"); code != 0 || strings.TrimSpace(out) != "ok" {
		t.Fatalf("tls wildcard: %d %q %q", code, out, errOut)
	}
}

func writeHostCert(t *testing.T, dir, host string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certPath, keyPath := filepath.Join(dir, "admin.crt"), filepath.Join(dir, "admin.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return certPath, keyPath
}
