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
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

func writeForTest(t *testing.T, path, body string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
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
	c.State.DataDir = t.TempDir()
	snap, err := config.FromConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	comps, err := buildComponents(config.NewStatic(snap), slog.New(slog.DiscardHandler), BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	var admin *serverComponent
	for _, c := range comps {
		if sc, ok := c.(*serverComponent); ok && sc.name == "admin" {
			admin = sc
		}
	}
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

// The metrics name the decoys. Who has set a token for them, and lets bouncers on
// other machines reach the admin listener, does not expect them to be open there.
func TestMetricsOnARemoteAdminListener(t *testing.T) {
	cp, kp := writeSelfSigned(t, t.TempDir())
	for name, c := range map[string]struct {
		listen     string
		token      bool
		open, warn bool
	}{
		"loopback":                {"127.0.0.1:0", false, true, false},
		"loopback, with a token":  {"127.0.0.1:0", true, true, false},
		"remote, with a token":    {"0.0.0.0:0", true, false, false},
		"remote, without a token": {"0.0.0.0:0", false, true, true},
	} {
		dir := t.TempDir()
		cfg := config.Defaults()
		cfg.Server.Listen, cfg.Server.AdminListen, cfg.Admin.AllowRemote = "127.0.0.1:0", c.listen, true
		cfg.Admin.TLS, cfg.State.DataDir = config.AdminTLS{CertFile: cp, KeyFile: kp}, dir
		if c.token {
			cfg.Observability.Metrics.BearerTokenFile = filepath.Join(dir, "metrics.token")
			writeForTest(t, cfg.Observability.Metrics.BearerTokenFile, "metrics-token-0123456789abcdef", 0o600)
		}
		writeForTest(t, filepath.Join(dir, "admin.token"), "admin-token-0123456789abcdef", 0o600)
		snap, err := config.FromConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(snap.Warnings, "\n"), "/metrics"); got != c.warn {
			t.Errorf("%s: warning %t", name, got)
		}
		comps, err := buildComponents(config.NewStatic(snap), slog.New(slog.DiscardHandler), BuildInfo{})
		if err != nil {
			t.Fatal(err)
		}
		var admin http.Handler
		for _, x := range comps {
			if sc, ok := x.(*serverComponent); ok && sc.name == "admin" {
				admin = sc.srv.Handler
			}
		}
		get := func(path, token string) int {
			r, w := httptest.NewRequest(http.MethodGet, path, http.NoBody), httptest.NewRecorder()
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			admin.ServeHTTP(w, r)
			return w.Code
		}
		for token, right := range map[string]bool{"": false, "wrong": false, "metrics-token-0123456789abcdef": c.token, "admin-token-0123456789abcdef": true} {
			if got := get("/metrics", token) == http.StatusOK; got != (c.open || right) {
				t.Errorf("%s: with the token %q: %t", name, token, got)
			}
		}
		if get("/healthz", "") != http.StatusOK {
			t.Errorf("%s: /healthz needs a token", name)
		}
	}
}
