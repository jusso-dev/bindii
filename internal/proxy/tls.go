package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/jusso-dev/bindii/internal/config"
)

// LetsEncryptStagingURL is the ACME staging directory.
const LetsEncryptStagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"

// certStore holds the static certificates. Reloading swaps the set
// atomically, so existing connections keep their certificate and new
// handshakes pick up the new one without dropping anything.
type certStore struct {
	certs atomic.Pointer[[]*tls.Certificate]
}

func (s *certStore) load(cs []config.Certificate) error {
	out := make([]*tls.Certificate, 0, len(cs))
	for _, c := range cs {
		kp, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return fmt.Errorf("load certificate %s: %w", c.CertFile, err)
		}
		if kp.Leaf == nil && len(kp.Certificate) > 0 {
			if leaf, err := x509.ParseCertificate(kp.Certificate[0]); err == nil {
				kp.Leaf = leaf
			}
		}
		out = append(out, &kp)
	}
	s.certs.Store(&out)
	return nil
}

func (s *certStore) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	p := s.certs.Load()
	if p == nil || len(*p) == 0 {
		return nil, errors.New("no static certificate")
	}
	certs := *p
	for _, c := range certs {
		if hello.SupportsCertificate(c) == nil {
			return c, nil
		}
	}
	return certs[0], nil
}

// TLSManager builds the server TLS configuration from static certificates
// and, optionally, ACME.
type TLSManager struct {
	static     certStore
	acme       *autocert.Manager
	minVersion atomic.Uint32
}

// NewTLSManager loads certificates and prepares ACME if enabled.
func NewTLSManager(c config.TLS) (*TLSManager, error) {
	m := &TLSManager{}
	if err := m.Reload(c); err != nil {
		return nil, err
	}
	if c.ACME.Enabled {
		m.acme = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(c.ACME.CacheDir),
			HostPolicy: autocert.HostWhitelist(c.ACME.Domains...),
			Email:      c.ACME.Email,
		}
		if c.ACME.Staging {
			m.acme.Client = &acme.Client{DirectoryURL: LetsEncryptStagingURL}
		}
	}
	return m, nil
}

// Reload replaces static certificates and the minimum version. On error
// the previous certificates stay in use.
func (m *TLSManager) Reload(c config.TLS) error {
	if err := m.static.load(c.Certificates); err != nil {
		return err
	}
	v := uint32(tls.VersionTLS12)
	if c.MinVersion == "1.3" {
		v = tls.VersionTLS13
	}
	m.minVersion.Store(v)
	return nil
}

// Config returns the server TLS configuration. Certificates and the
// minimum version are resolved per handshake so reloads apply to new
// connections only.
func (m *TLSManager) Config(nextProtos []string) *tls.Config {
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: nextProtos,
	}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := base.Clone()
		c.GetConfigForClient = nil
		c.MinVersion = uint16(m.minVersion.Load())
		c.GetCertificate = m.getCertificate
		if m.acme != nil {
			c.NextProtos = append(c.NextProtos, acme.ALPNProto)
		}
		return c, nil
	}
	base.GetCertificate = m.getCertificate
	return base
}

func (m *TLSManager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if m.acme != nil {
		if hello.ServerName != "" && m.acme.HostPolicy(hello.Context(), strings.ToLower(hello.ServerName)) == nil {
			return m.acme.GetCertificate(hello)
		}
		for _, p := range hello.SupportedProtos {
			if p == acme.ALPNProto {
				return m.acme.GetCertificate(hello)
			}
		}
	}
	return m.static.get(hello)
}

// ACMEHandler serves HTTP-01 challenges and passes other requests to
// fallback. It is nil-safe: without ACME it returns fallback.
func (m *TLSManager) ACMEHandler(fallback http.Handler) http.Handler {
	if m == nil || m.acme == nil {
		return fallback
	}
	return m.acme.HTTPHandler(fallback)
}

// RedirectHTTPS redirects every request to the same host and path on
// HTTPS, using httpsPort when it is not 443.
func RedirectHTTPS(httpsPort string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r.Host)
		if host == "" || strings.ContainsAny(host, "/\\@?#") {
			writeGeneric(w, http.StatusBadRequest)
			return
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if httpsPort != "" && httpsPort != "443" {
			host += ":" + httpsPort
		}
		// The target is always https on the requested host; the host is
		// validated above, so this cannot redirect off-site beyond what
		// the client already asked for.
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect) // #nosec G710 -- same-host scheme upgrade
	})
}
